"""Banking core: money parsing, accounts, cards, bills, top-ups, signed transfers, reversal, reconciliation.

All money is stored as integer minor units (paisa). Amounts enter as strings and are
parsed with Decimal; floats are never used.
"""
import re
import secrets
import uuid
from datetime import timedelta
from decimal import Decimal

from flask import current_app
from sqlalchemy import case, func
from sqlalchemy.exc import IntegrityError

from . import kms, pqc
from .audit import audit
from .errors import (AuthError, BankError, Conflict, Forbidden, InsufficientFunds, NotFound,
                     ValidationError)
from .extensions import db
from .models import Account, Beneficiary, Card, Device, LedgerEntry, Transaction, User, utcnow
from .notifications import notify

MAX_AMOUNT = Decimal("10000000.00")
SYSTEM_ACCOUNT = "QS-SYSTEM-CASH"
BILLER_SETTLEMENT_ACCOUNT = "QS-BILLER-SETTLEMENT"
TELCO_SETTLEMENT_ACCOUNT = "QS-TELCO-SETTLEMENT"
MERCHANT_SETTLEMENT_ACCOUNT = "QS-MERCHANT-SETTLEMENT"

SUPPORTED_BILLERS = {
    "LESCO": {"name": "Lahore Electric Supply (LESCO)", "category": "Electricity", "fee_minor": 0},
    "KELECTRIC": {"name": "K-Electric", "category": "Electricity", "fee_minor": 0},
    "SNGPL": {"name": "Sui Northern Gas (SNGPL)", "category": "Gas", "fee_minor": 0},
    "SSGC": {"name": "Sui Southern Gas (SSGC)", "category": "Gas", "fee_minor": 0},
    "PTCL": {"name": "PTCL Landline & Broadband", "category": "Internet", "fee_minor": 0},
    "WASA": {"name": "WASA Water Supply", "category": "Water", "fee_minor": 0},
    "CHALLAN": {"name": "1Link Government E-Challan", "category": "Government", "fee_minor": 2500},
}

SUPPORTED_TELCOS = {
    "JAZZ": {"name": "Jazz / Mobilink", "prefixes": ("030",)},
    "TELENOR": {"name": "Telenor Pakistan", "prefixes": ("034",)},
    "ZONG": {"name": "Zong 4G", "prefixes": ("031",)},
    "UFONE": {"name": "Ufone 4G", "prefixes": ("033",)},
}


def to_minor(value) -> int:
    if not isinstance(value, str):
        raise ValidationError("amount must be a string such as \"100.00\"", "invalid_amount")
    s = value.strip()
    if not re.fullmatch(r"\d{1,9}(\.\d{1,2})?", s):
        raise ValidationError("amount must be a plain number with at most 2 decimal places", "invalid_amount")
    d = Decimal(s)
    if d <= 0:
        raise ValidationError("amount must be greater than zero", "invalid_amount")
    if d > MAX_AMOUNT:
        raise ValidationError("amount exceeds the allowed maximum", "invalid_amount")
    return int(d * 100)


def fmt_minor(minor: int) -> str:
    return f"{Decimal(int(minor)) / 100:.2f}"


def mask_account(number: str) -> str:
    if not number or len(number) <= 4:
        return "••••"
    return "•••• •••• " + number[-4:]


def available_balance_minor(acct: Account) -> int:
    return max(0, int(acct.balance_minor) - int(acct.held_minor or 0))


def _new_number_and_iban():
    while True:
        digits = "".join(secrets.choice("0123456789") for _ in range(10))
        number = "QS" + digits
        iban = f"PK36QSHB000000{digits}"
        if not Account.query.filter((Account.account_number == number) | (Account.iban == iban)).first():
            return number, iban


def _new_reference():
    return "QS" + utcnow().strftime("%y%m%d") + secrets.token_hex(4).upper()


def create_account(user, account_type="Current"):
    if account_type not in ("Current", "Savings", "Asaan Digital"):
        raise ValidationError("account_type must be Current, Savings, or Asaan Digital")
    if Account.query.filter_by(user_id=user.id).count() >= 5:
        raise Conflict("account limit reached (maximum 5 accounts)", "account_limit")
    number, iban = _new_number_and_iban()
    acct = Account(
        user_id=user.id,
        account_number=number,
        iban=iban,
        account_type=account_type,
        currency="PKR",
        balance_minor=0,
        held_minor=0,
    )
    db.session.add(acct)
    audit("account.created", user.id, account_number=acct.account_number, account_type=account_type)
    notify(user, "account", "New Account Opened",
           f"Your {account_type} account ({mask_account(acct.account_number)}) is now active.")
    db.session.commit()
    return acct


def _system_account(account_number=SYSTEM_ACCOUNT):
    sysacct = Account.query.filter_by(account_number=account_number).first()
    if not sysacct:
        sysacct = Account(
            account_number=account_number,
            iban=None,
            account_type="System",
            is_system=True,
            currency="PKR",
            balance_minor=0,
        )
        db.session.add(sysacct)
        db.session.flush()
    return sysacct


def _lock_accounts(ids):
    """Row-lock accounts in a fixed order (prevents deadlocks and double spending on PostgreSQL)."""
    rows = (Account.query.filter(Account.id.in_(ids)).order_by(Account.id)
            .populate_existing().with_for_update().all())
    return {a.id: a for a in rows}


def _post(tx, debit_acct, credit_acct, amount_minor=None):
    amt = tx.amount_minor if amount_minor is None else amount_minor
    debit_acct.balance_minor -= amt
    credit_acct.balance_minor += amt
    db.session.add_all([
        LedgerEntry(tx_id=tx.id, account_id=debit_acct.id, direction="DEBIT", amount_minor=amt),
        LedgerEntry(tx_id=tx.id, account_id=credit_acct.id, direction="CREDIT", amount_minor=amt),
    ])


def _new_tx(**kw):
    return Transaction(id=str(uuid.uuid4()), reference=_new_reference(), nonce=secrets.token_hex(16), **kw)


def _today_outgoing_minor(user_id: int) -> int:
    start_of_day = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    total = (db.session.query(func.coalesce(func.sum(Transaction.amount_minor), 0))
             .filter(
                 Transaction.user_id == user_id,
                 Transaction.kind.in_(("transfer", "bill_payment", "mobile_topup", "card_payment")),
                 Transaction.status.in_(("COMPLETED", "PENDING_REVIEW")),
                 Transaction.created_at >= start_of_day,
             ).scalar())
    return int(total or 0)


def deposit(admin, account_number, amount_str):
    """Development/admin helper: moves test funds from the system cash account into a customer account."""
    if not current_app.config.get("ALLOW_TEST_DEPOSITS"):
        raise Forbidden("test deposits are disabled", "deposits_disabled")
    amount = to_minor(amount_str)
    target = Account.query.filter(
        ((Account.account_number == account_number) | (Account.iban == account_number)),
        Account.is_system.is_(False),
    ).first()
    if not target:
        raise NotFound("account not found")
    sysacct = _system_account(SYSTEM_ACCOUNT)
    try:
        accts = _lock_accounts([sysacct.id, target.id])
        now = utcnow()
        tx = _new_tx(
            user_id=admin.id, from_account_id=sysacct.id, to_account_id=target.id,
            amount_minor=amount, currency=target.currency, kind="deposit",
            status="COMPLETED", expires_at=now, completed_at=now, note="Account funding",
        )
        db.session.add(tx)
        db.session.flush()
        _post(tx, accts[sysacct.id], accts[target.id])
        audit("deposit.completed", admin.id, tx_id=tx.id, account=target.account_number, amount=fmt_minor(amount))
        owner = db.session.get(User, target.user_id)
        if owner:
            notify(owner, "transaction", "Account Credited",
                   f"PKR {fmt_minor(amount)} was credited to your account {mask_account(target.account_number)}.")
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    return tx


def add_beneficiary(user, account_number, name, nickname=None):
    """Internal verification: matches account number or IBAN and holder full name."""
    identifier = account_number.strip().upper()
    acct = Account.query.filter(
        ((Account.account_number == identifier) | (Account.iban == identifier)),
        Account.is_system.is_(False),
    ).first()
    canonical_num = acct.account_number if acct else identifier
    if Beneficiary.query.filter_by(user_id=user.id, account_number=canonical_num).first():
        raise Conflict("beneficiary already exists", "duplicate_beneficiary")

    status = "unverified"
    if acct and acct.user_id:
        holder = db.session.get(User, acct.user_id)
        if holder and holder.full_name.strip().lower() == name.strip().lower():
            status = "verified"

    ben = Beneficiary(
        user_id=user.id,
        account_number=canonical_num,
        iban=acct.iban if acct else (identifier if identifier.startswith("PK") else None),
        bank_name="Secure Bank",
        name=name.strip(),
        nickname=(nickname or "").strip()[:60] or None,
        status=status,
    )
    db.session.add(ben)
    audit("beneficiary.added", user.id, account_number=canonical_num, status=status)
    notify(user, "beneficiary", "Beneficiary Added",
           f"Beneficiary {ben.name} ({mask_account(canonical_num)}) was added ({status}).", send_email=True)
    db.session.commit()
    return ben


def remove_beneficiary(user, ben_id: int):
    ben = Beneficiary.query.filter_by(id=ben_id, user_id=user.id).first()
    if not ben:
        raise NotFound("beneficiary not found")
    acct_num = ben.account_number
    db.session.delete(ben)
    audit("beneficiary.removed", user.id, account_number=acct_num)
    db.session.commit()


def lookup_account(identifier: str) -> dict:
    ident = identifier.strip().upper()
    acct = Account.query.filter(
        ((Account.account_number == ident) | (Account.iban == ident)),
        Account.is_system.is_(False),
    ).first()
    if not acct or not acct.user_id:
        raise NotFound("beneficiary account not found in Secure Bank")
    holder = db.session.get(User, acct.user_id)
    return {
        "account_number": acct.account_number,
        "iban": acct.iban,
        "account_type": acct.account_type,
        "holder_name": holder.full_name if holder else "Account Holder",
    }


def _check_transfer_limits(user: User, amount_minor: int):
    if amount_minor > int(user.per_tx_limit_minor):
        raise ValidationError(
            f"amount exceeds your per-transaction limit of PKR {fmt_minor(user.per_tx_limit_minor)}",
            "per_tx_limit_exceeded",
        )
    spent = _today_outgoing_minor(user.id)
    if spent + amount_minor > int(user.daily_limit_minor):
        raise ValidationError(
            f"transfer exceeds your daily limit of PKR {fmt_minor(user.daily_limit_minor)}",
            "daily_limit_exceeded",
        )


def prepare_transfer(user, from_account_id, to_account_number, amount_str, idempotency_key=None, note=None):
    amount = to_minor(amount_str)
    src = Account.query.filter_by(id=from_account_id, user_id=user.id, is_system=False).first()
    if not src:
        raise NotFound("account not found")
    if src.status != "ACTIVE":
        raise Forbidden("source account is currently frozen", "account_frozen")

    target_ident = to_account_number.strip().upper()
    dst = Account.query.filter(
        ((Account.account_number == target_ident) | (Account.iban == target_ident)),
        Account.is_system.is_(False),
    ).first()
    if not dst:
        raise ValidationError("receiver account not found", "receiver_not_found")
    if dst.id == src.id:
        raise ValidationError("sender and receiver must be different accounts", "same_account")

    if idempotency_key:
        existing = Transaction.query.filter_by(user_id=user.id, idempotency_key=idempotency_key).first()
        if existing:
            if (existing.from_account_id, existing.to_account_id, existing.amount_minor) != (src.id, dst.id, amount):
                raise Conflict("idempotency key was already used with different parameters", "idempotency_conflict")
            return existing

    ben = Beneficiary.query.filter_by(user_id=user.id, account_number=dst.account_number).first()
    if not ben or ben.status != "verified":
        raise Forbidden("receiver must be a verified beneficiary", "beneficiary_not_verified")

    _check_transfer_limits(user, amount)

    if available_balance_minor(src) < amount:
        raise InsufficientFunds("insufficient available balance")

    ttl = current_app.config["TRANSFER_TTL_SECONDS"]
    tx = _new_tx(
        user_id=user.id,
        from_account_id=src.id,
        to_account_id=dst.id,
        amount_minor=amount,
        fee_minor=0,
        currency=src.currency,
        kind="transfer",
        status="PENDING_SIGNATURE",
        idempotency_key=idempotency_key,
        note=(note or "").strip()[:200] or None,
        expires_at=(utcnow() + timedelta(seconds=ttl)).replace(microsecond=0),
    )
    db.session.add(tx)
    audit("transfer.prepared", user.id, tx_id=tx.id, amount=fmt_minor(amount))
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        existing = Transaction.query.filter_by(user_id=user.id, idempotency_key=idempotency_key).first()
        if existing:
            return existing
        raise
    return tx


def _complete_transfer_locked(tx: Transaction, user: User, sig: bytes, *,
                              device_id: int | None = None, key_version: int | None = None):
    try:
        accts = _lock_accounts([tx.from_account_id, tx.to_account_id])
        sender, receiver = accts[tx.from_account_id], accts[tx.to_account_id]
        if available_balance_minor(sender) < tx.amount_minor:
            tx.status, tx.failure_reason = "FAILED", "insufficient_funds"
            audit("transfer.failed", user.id, tx_id=tx.id, reason="insufficient_funds")
            db.session.commit()
            raise InsufficientFunds("insufficient available balance")
        _post(tx, sender, receiver)
        tx.status, tx.completed_at = "COMPLETED", utcnow()
        tx.device_id = device_id
        tx.crypto_key_version = key_version
        tx.signature = sig
        tx.pqc_algorithm = "ML-DSA-65"
        audit("transfer.completed", user.id, tx_id=tx.id, device_id=device_id, key_version=key_version)
        notify(user, "transaction", "Transfer Sent",
               f"PKR {fmt_minor(tx.amount_minor)} transferred to {mask_account(receiver.account_number)} (Ref: {tx.reference}).",
               send_email=True)
        if receiver.user_id and receiver.user_id != user.id:
            rx_user = db.session.get(User, receiver.user_id)
            if rx_user:
                notify(rx_user, "transaction", "Funds Received",
                       f"PKR {fmt_minor(tx.amount_minor)} received in account {mask_account(receiver.account_number)} (Ref: {tx.reference}).")
        db.session.commit()
    except BankError:
        raise
    except Exception:
        db.session.rollback()
        raise
    return tx


def execute_transfer(user, tx_id, device_id, signature: bytes):
    """Verify the device's ML-DSA-65 post-quantum signature, then move the money atomically."""
    tx = (Transaction.query.filter_by(id=tx_id, user_id=user.id, kind="transfer")
          .populate_existing().with_for_update().first())
    if tx is None:
        raise NotFound("transaction not found")
    if tx.status == "COMPLETED":
        return tx
    if tx.status != "PENDING_SIGNATURE":
        raise Conflict(f"transaction is {tx.status}", "invalid_state")
    if utcnow() > tx.expires_at:
        tx.status, tx.failure_reason = "EXPIRED", "expired"
        audit("transfer.expired", user.id, tx_id=tx.id)
        db.session.commit()
        raise Conflict("transfer request has expired", "expired")

    device = Device.query.filter_by(id=device_id, user_id=user.id, status="active").first()
    if device is None:
        raise Forbidden("device is not registered or has been revoked", "device_invalid")
    if not pqc.verify(device.public_key, pqc.canonical_payload(tx), signature):
        audit("transfer.signature_invalid", user.id, tx_id=tx.id, device_id=device.id)
        db.session.commit()
        raise AuthError("transaction signature is invalid", "signature_invalid")

    return _complete_transfer_locked(tx, user, signature, device_id=device.id)


def execute_managed_transfer(user, tx_id):
    """Sign and execute a verified transfer using the customer's versioned KMS-managed ML-DSA-65 key."""
    tx = (Transaction.query.filter_by(id=tx_id, user_id=user.id, kind="transfer")
          .populate_existing().with_for_update().first())
    if tx is None:
        raise NotFound("transaction not found")
    if tx.status == "COMPLETED":
        return tx
    if tx.status != "PENDING_SIGNATURE":
        raise Conflict(f"transaction is {tx.status}", "invalid_state")
    if utcnow() > tx.expires_at:
        tx.status, tx.failure_reason = "EXPIRED", "expired"
        audit("transfer.expired", user.id, tx_id=tx.id)
        db.session.commit()
        raise Conflict("transfer request has expired", "expired")

    payload = pqc.canonical_payload(tx)
    sig, key_ver = kms.sign_with_managed_key(payload, user.id)
    if not kms.verify_managed_signature(payload, sig, key_ver, user.id):
        raise AuthError("cryptographic authorization verification failed", "signature_invalid")

    return _complete_transfer_locked(tx, user, sig, key_version=key_ver)


def hold_transfer_for_review(user: User, tx_id: str, risk_score: int, decision: str):
    """Place a suspicious transfer on PENDING_REVIEW and reserve funds in held_minor."""
    tx = (Transaction.query.filter_by(id=tx_id, user_id=user.id, kind="transfer")
          .populate_existing().with_for_update().first())
    if tx is None:
        raise NotFound("transaction not found")
    if tx.status != "PENDING_SIGNATURE":
        raise Conflict(f"transaction is {tx.status}", "invalid_state")

    accts = _lock_accounts([tx.from_account_id])
    sender = accts[tx.from_account_id]
    if available_balance_minor(sender) < tx.amount_minor:
        tx.status, tx.failure_reason = "FAILED", "insufficient_funds"
        db.session.commit()
        raise InsufficientFunds("insufficient available balance")

    sender.held_minor += tx.amount_minor
    tx.status = "PENDING_REVIEW"
    tx.risk_score = risk_score
    tx.risk_decision = decision
    audit("transfer.held_for_review", user.id, tx_id=tx.id, risk_score=risk_score)
    notify(user, "security", "Transfer Under Security Review",
           f"Your transfer of PKR {fmt_minor(tx.amount_minor)} (Ref: {tx.reference}) is temporarily held for verification.",
           send_email=True)
    db.session.commit()
    return tx


def resolve_held_transfer(analyst: User, tx_id: str, approve: bool, reason: str):
    """Fraud analyst approves or rejects a PENDING_REVIEW transfer atomically."""
    tx = (Transaction.query.filter_by(id=tx_id).populate_existing().with_for_update().first())
    if tx is None:
        raise NotFound("transaction not found")
    if tx.status != "PENDING_REVIEW":
        raise Conflict(f"transaction is {tx.status}, not pending review", "invalid_state")

    accts = _lock_accounts([tx.from_account_id, tx.to_account_id])
    sender, receiver = accts[tx.from_account_id], accts[tx.to_account_id]
    owner = db.session.get(User, tx.user_id)

    sender.held_minor = max(0, int(sender.held_minor) - int(tx.amount_minor))
    if approve:
        if sender.balance_minor < tx.amount_minor:
            tx.status, tx.failure_reason = "FAILED", "insufficient_funds"
            db.session.commit()
            raise InsufficientFunds("insufficient balance on source account")
        payload = pqc.canonical_payload(tx)
        sig, key_ver = kms.sign_with_managed_key(payload, owner.id)
        _post(tx, sender, receiver)
        tx.status, tx.completed_at = "COMPLETED", utcnow()
        tx.crypto_key_version, tx.signature, tx.pqc_algorithm = key_ver, sig, "ML-DSA-65"
        audit("transfer.review_approved", analyst.id, tx_id=tx.id, reason=reason)
        notify(owner, "transaction", "Held Transfer Approved",
               f"Your transfer of PKR {fmt_minor(tx.amount_minor)} (Ref: {tx.reference}) was approved and completed.",
               send_email=True)
    else:
        tx.status = "BLOCKED"
        tx.failure_reason = f"Rejected on review: {reason[:80]}"
        audit("transfer.review_rejected", analyst.id, tx_id=tx.id, reason=reason)
        notify(owner, "security", "Held Transfer Blocked",
               f"Your transfer (Ref: {tx.reference}) was declined after security review. Contact support or submit an appeal.",
               send_email=True)
    db.session.commit()
    return tx


def _execute_service_debit(user: User, from_account_id: int, settlement_acct_num: str,
                           kind: str, amount_str: str, fee_minor: int, note: str,
                           idempotency_key: str | None = None) -> Transaction:
    amount = to_minor(amount_str)
    total = amount + fee_minor
    src = Account.query.filter_by(id=from_account_id, user_id=user.id, is_system=False).first()
    if not src:
        raise NotFound("account not found")
    if src.status != "ACTIVE":
        raise Forbidden("source account is frozen", "account_frozen")
    _check_transfer_limits(user, total)

    if idempotency_key:
        existing = Transaction.query.filter_by(user_id=user.id, idempotency_key=idempotency_key).first()
        if existing:
            return existing

    dst = _system_account(settlement_acct_num)
    try:
        accts = _lock_accounts([src.id, dst.id])
        sender, receiver = accts[src.id], accts[dst.id]
        if available_balance_minor(sender) < total:
            raise InsufficientFunds("insufficient available balance")
        now = utcnow()
        tx = _new_tx(
            user_id=user.id, from_account_id=sender.id, to_account_id=receiver.id,
            amount_minor=total, fee_minor=fee_minor, currency=sender.currency,
            kind=kind, status="COMPLETED", idempotency_key=idempotency_key,
            expires_at=now, completed_at=now, note=note[:200],
        )
        db.session.add(tx)
        db.session.flush()
        payload = pqc.canonical_payload(tx)
        sig, key_ver = kms.sign_with_managed_key(payload, user.id)
        tx.signature, tx.crypto_key_version, tx.pqc_algorithm = sig, key_ver, "ML-DSA-65"
        _post(tx, sender, receiver)
        audit(f"{kind}.completed", user.id, tx_id=tx.id, amount=fmt_minor(total))
        db.session.commit()
        return tx
    except BankError:
        db.session.rollback()
        raise
    except Exception:
        db.session.rollback()
        raise


def pay_bill(user: User, from_account_id: int, biller_code: str, consumer_number: str,
             amount_str: str, idempotency_key: str | None = None) -> Transaction:
    bcode = (biller_code or "").strip().upper()
    if bcode not in SUPPORTED_BILLERS:
        raise ValidationError("unsupported biller selected", "invalid_biller")
    cnum = (consumer_number or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9-]{5,24}", cnum):
        raise ValidationError("consumer/reference number must be 5 to 24 alphanumeric characters")
    biller = SUPPORTED_BILLERS[bcode]
    tx = _execute_service_debit(
        user, from_account_id, BILLER_SETTLEMENT_ACCOUNT, "bill_payment",
        amount_str, biller["fee_minor"], f"{biller['name']} ({cnum}) [Sandbox]",
        idempotency_key=idempotency_key,
    )
    notify(user, "transaction", "Bill Payment Completed",
           f"PKR {fmt_minor(tx.amount_minor)} paid to {biller['name']} for consumer {cnum} (Ref: {tx.reference}).")
    db.session.commit()
    return tx


def mobile_topup(user: User, from_account_id: int, telco_code: str, phone_number: str,
                 amount_str: str, idempotency_key: str | None = None) -> Transaction:
    tcode = (telco_code or "").strip().upper()
    if tcode not in SUPPORTED_TELCOS:
        raise ValidationError("unsupported mobile network", "invalid_telco")
    phone = re.sub(r"[\s-]", "", (phone_number or "").strip())
    if not re.fullmatch(r"03\d{9}", phone):
        raise ValidationError("mobile number must be an 11-digit number starting with 03")
    telco = SUPPORTED_TELCOS[tcode]
    tx = _execute_service_debit(
        user, from_account_id, TELCO_SETTLEMENT_ACCOUNT, "mobile_topup",
        amount_str, 0, f"{telco['name']} Top-up ({phone}) [Sandbox]",
        idempotency_key=idempotency_key,
    )
    notify(user, "transaction", "Mobile Top-up Completed",
           f"PKR {fmt_minor(tx.amount_minor)} mobile load sent to {phone} ({telco['name']}) (Ref: {tx.reference}).")
    db.session.commit()
    return tx


def issue_card(user: User, account_id: int, card_label: str = "Debit Card", network: str = "Visa") -> Card:
    acct = Account.query.filter_by(id=account_id, user_id=user.id, is_system=False).first()
    if not acct:
        raise NotFound("account not found")
    if network not in ("Visa", "Mastercard", "PayPak"):
        raise ValidationError("network must be Visa, Mastercard, or PayPak")
    if Card.query.filter_by(user_id=user.id).filter(Card.status != "DEACTIVATED").count() >= 4:
        raise Conflict("maximum active cards reached (4)", "card_limit")
    prefix = {"Visa": "4532", "Mastercard": "5412", "PayPak": "6201"}[network]
    last4 = "".join(secrets.choice("0123456789") for _ in range(4))
    now = utcnow()
    card = Card(
        user_id=user.id,
        account_id=acct.id,
        card_label=(card_label or "Debit Card").strip()[:60],
        network=network,
        masked_pan=f"{prefix} •••• •••• {last4}",
        last4=last4,
        expiry_month=now.month,
        expiry_year=now.year + 4,
        status="ACTIVE",
    )
    db.session.add(card)
    audit("card.issued", user.id, account_id=acct.id, network=network, last4=last4)
    notify(user, "card", "Debit Card Issued",
           f"Your {network} debit card ending in {last4} has been issued.")
    db.session.commit()
    return card


def card_purchase(user: User, card_id: int, merchant_name: str, amount_str: str,
                  is_online: bool = False, is_international: bool = False) -> Transaction:
    card = Card.query.filter_by(id=card_id, user_id=user.id).first()
    if not card:
        raise NotFound("card not found")
    if card.status != "ACTIVE":
        raise Forbidden(f"card is {card.status.lower()} and cannot be used", "card_inactive")
    if is_online and not card.online_enabled:
        raise Forbidden("online payments are disabled for this card", "card_online_disabled")
    if is_international and not card.international_enabled:
        raise Forbidden("international usage is disabled for this card", "card_intl_disabled")
    amt = to_minor(amount_str)
    if amt > int(card.daily_limit_minor):
        raise ValidationError(
            f"purchase exceeds card daily limit of PKR {fmt_minor(card.daily_limit_minor)}",
            "card_limit_exceeded",
        )
    merch = (merchant_name or "Card Merchant").strip()[:80]
    tx = _execute_service_debit(
        user, card.account_id, MERCHANT_SETTLEMENT_ACCOUNT, "card_payment",
        amount_str, 0, f"Card ••••{card.last4} - {merch} [Sandbox]",
    )
    notify(user, "card", "Card Purchase Alert",
           f"PKR {fmt_minor(tx.amount_minor)} spent at {merch} on card ending {card.last4}.")
    db.session.commit()
    return tx


def reverse_transaction(admin, tx_id, reason):
    orig = (Transaction.query.filter_by(id=tx_id).populate_existing().with_for_update().first())
    if orig is None:
        raise NotFound("transaction not found")
    if orig.kind != "transfer" or orig.status != "COMPLETED":
        raise Conflict("only completed transfers can be reversed", "not_reversible")
    try:
        accts = _lock_accounts([orig.from_account_id, orig.to_account_id])
        sender, receiver = accts[orig.from_account_id], accts[orig.to_account_id]
        if receiver.balance_minor < orig.amount_minor:
            raise InsufficientFunds("receiver no longer holds the funds; manual review required")
        now = utcnow()
        rev = _new_tx(
            user_id=admin.id, from_account_id=receiver.id, to_account_id=sender.id,
            amount_minor=orig.amount_minor, currency=orig.currency, kind="reversal",
            status="COMPLETED", expires_at=now, completed_at=now,
            reverses_tx_id=orig.id, note=(reason or "")[:200],
        )
        db.session.add(rev)
        db.session.flush()
        _post(rev, receiver, sender)
        orig.status = "REVERSED"
        audit("transfer.reversed", admin.id, tx_id=orig.id, reversal_tx_id=rev.id)
        db.session.commit()
    except BankError:
        db.session.rollback()
        raise
    except Exception:
        db.session.rollback()
        raise
    return rev


def reconcile():
    signed = func.sum(case((LedgerEntry.direction == "CREDIT", LedgerEntry.amount_minor),
                           else_=-LedgerEntry.amount_minor))
    sums = {aid: int(total or 0) for aid, total in
            db.session.query(LedgerEntry.account_id, signed).group_by(LedgerEntry.account_id).all()}
    mismatches = [
        {"account_number": a.account_number, "stored": fmt_minor(a.balance_minor),
         "from_ledger": fmt_minor(sums.get(a.id, 0))}
        for a in Account.query.all() if sums.get(a.id, 0) != a.balance_minor
    ]
    totals = dict(db.session.query(LedgerEntry.direction, func.sum(LedgerEntry.amount_minor))
                  .group_by(LedgerEntry.direction).all())
    debits, credits = int(totals.get("DEBIT") or 0), int(totals.get("CREDIT") or 0)
    return {"ok": not mismatches and debits == credits, "total_debits": fmt_minor(debits),
            "total_credits": fmt_minor(credits), "mismatches": mismatches}
