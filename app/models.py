import uuid
from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, UniqueConstraint, event

from .extensions import db


def utcnow():
    """Naive UTC time (works the same on PostgreSQL and SQLite)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    email = db.Column(db.String(254), unique=True, nullable=False)
    phone = db.Column(db.String(20))
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(100), nullable=False)
    role = db.Column(db.String(24), nullable=False, default="customer")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime)
    status = db.Column(db.String(12), nullable=False, default="ACTIVE")  # ACTIVE | HELD | RESTRICTED
    hold_reason = db.Column(db.String(150))
    hold_since = db.Column(db.DateTime)
    otp_failures = db.Column(db.Integer, nullable=False, default=0)
    mfa_enabled = db.Column(db.Boolean, nullable=False, default=True)
    preferred_mfa = db.Column(db.String(20), nullable=False, default="otp")  # otp | passkey | both
    daily_limit_minor = db.Column(db.BigInteger, nullable=False, default=50_000_000)   # PKR 500,000.00
    per_tx_limit_minor = db.Column(db.BigInteger, nullable=False, default=25_000_000) # PKR 250,000.00
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    __table_args__ = (
        CheckConstraint("role IN ('customer','admin','fraud_analyst','security_analyst','support')", name="ck_user_role"),
        CheckConstraint("status IN ('ACTIVE','HELD','RESTRICTED')", name="ck_user_status"),
        CheckConstraint("preferred_mfa IN ('otp','passkey','both')", name="ck_user_pref_mfa"),
    )


class Session(db.Model):
    __tablename__ = "sessions"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    csrf_token_hash = db.Column(db.String(64))
    scope = db.Column(db.String(16), nullable=False, default="full")  # full | unlock | stepup
    device_label = db.Column(db.String(120), nullable=False, default="Web Browser")
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.String(255))
    device_fingerprint = db.Column(db.String(64))
    is_remembered = db.Column(db.Boolean, nullable=False, default=False)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    revoked = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class TrustedDeviceRecord(db.Model):
    """Remembered browser/device bindings stored with hashed tokens."""
    __tablename__ = "trusted_devices"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    device_token_hash = db.Column(db.String(64), unique=True, nullable=False)
    device_fingerprint = db.Column(db.String(64), nullable=False)
    label = db.Column(db.String(120), nullable=False)
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.String(255))
    trusted_until = db.Column(db.DateTime, nullable=False)
    revoked = db.Column(db.Boolean, nullable=False, default=False)
    approved = db.Column(db.Boolean, nullable=False, default=True)
    last_used_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class LoginActivity(db.Model):
    __tablename__ = "login_activity"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    username_attempted = db.Column(db.String(64), nullable=False)
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.String(255))
    device_fingerprint = db.Column(db.String(64))
    is_new_device = db.Column(db.Boolean, nullable=False, default=False)
    risk_level = db.Column(db.String(10), nullable=False, default="LOW")
    outcome = db.Column(db.String(32), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class Device(db.Model):
    """A trusted signing device. Only the PUBLIC key is stored; the private key stays on the device."""
    __tablename__ = "devices"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    public_key = db.Column(db.LargeBinary, nullable=False)
    key_id = db.Column(db.String(32), nullable=False)
    status = db.Column(db.String(10), nullable=False, default="active")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    __table_args__ = (
        UniqueConstraint("user_id", "key_id", name="uq_device_user_key"),
        CheckConstraint("status IN ('active','revoked')", name="ck_device_status"),
    )


class CryptoKey(db.Model):
    """Versioned post-quantum key metadata & AES-256-GCM wrapped private material."""
    __tablename__ = "crypto_keys"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    purpose = db.Column(db.String(40), nullable=False)  # tx_signing_mldsa65 | hybrid_envelope_x25519_mlkem768
    version = db.Column(db.Integer, nullable=False, default=1)
    algorithm = db.Column(db.String(64), nullable=False)
    public_key = db.Column(db.LargeBinary, nullable=False)
    secondary_public_key = db.Column(db.LargeBinary)  # X25519 public key for hybrid KEM
    encrypted_private_key = db.Column(db.LargeBinary, nullable=False)
    status = db.Column(db.String(12), nullable=False, default="active")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    rotated_at = db.Column(db.DateTime)
    __table_args__ = (
        CheckConstraint("status IN ('active','rotated','revoked')", name="ck_cryptokey_status"),
    )


class Account(db.Model):
    __tablename__ = "accounts"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    account_number = db.Column(db.String(24), unique=True, nullable=False)
    iban = db.Column(db.String(34), unique=True)
    account_type = db.Column(db.String(24), nullable=False, default="Current")
    currency = db.Column(db.String(3), nullable=False, default="PKR")
    balance_minor = db.Column(db.BigInteger, nullable=False, default=0)
    held_minor = db.Column(db.BigInteger, nullable=False, default=0)
    status = db.Column(db.String(12), nullable=False, default="ACTIVE")
    is_system = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    __table_args__ = (
        CheckConstraint("balance_minor >= 0 OR is_system", name="ck_balance_nonnegative"),
        CheckConstraint("held_minor >= 0", name="ck_held_nonnegative"),
        CheckConstraint("status IN ('ACTIVE','FROZEN')", name="ck_account_status"),
    )


class Beneficiary(db.Model):
    __tablename__ = "beneficiaries"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    account_number = db.Column(db.String(24), nullable=False)
    iban = db.Column(db.String(34))
    bank_name = db.Column(db.String(80), nullable=False, default="Secure Bank")
    name = db.Column(db.String(100), nullable=False)
    nickname = db.Column(db.String(60))
    status = db.Column(db.String(12), nullable=False, default="unverified")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    __table_args__ = (
        UniqueConstraint("user_id", "account_number", name="uq_beneficiary"),
        CheckConstraint("status IN ('verified','unverified')", name="ck_beneficiary_status"),
    )


class Transaction(db.Model):
    __tablename__ = "transactions"
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    reference = db.Column(db.String(32), unique=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    from_account_id = db.Column(db.Integer, db.ForeignKey("accounts.id"), nullable=False)
    to_account_id = db.Column(db.Integer, db.ForeignKey("accounts.id"), nullable=False)
    from_account = db.relationship("Account", foreign_keys=[from_account_id])
    to_account = db.relationship("Account", foreign_keys=[to_account_id])
    amount_minor = db.Column(db.BigInteger, nullable=False)
    fee_minor = db.Column(db.BigInteger, nullable=False, default=0)
    currency = db.Column(db.String(3), nullable=False, default="PKR")
    kind = db.Column(db.String(16), nullable=False, default="transfer")
    status = db.Column(db.String(20), nullable=False, default="PENDING_SIGNATURE")
    nonce = db.Column(db.String(64), unique=True, nullable=False)
    idempotency_key = db.Column(db.String(64))
    expires_at = db.Column(db.DateTime, nullable=False)
    device_id = db.Column(db.Integer, db.ForeignKey("devices.id"))
    crypto_key_version = db.Column(db.Integer)
    signature = db.Column(db.LargeBinary)
    pqc_algorithm = db.Column(db.String(40))
    reverses_tx_id = db.Column(db.String(36), db.ForeignKey("transactions.id"))
    failure_reason = db.Column(db.String(120))
    note = db.Column(db.String(200))
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    risk_decision = db.Column(db.String(30))
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    completed_at = db.Column(db.DateTime)
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="ck_tx_amount_positive"),
        CheckConstraint("fee_minor >= 0", name="ck_tx_fee_nonnegative"),
        CheckConstraint("from_account_id <> to_account_id", name="ck_tx_distinct_accounts"),
        CheckConstraint(
            "kind IN ('transfer','deposit','reversal','bill_payment','mobile_topup','card_payment')",
            name="ck_tx_kind",
        ),
        CheckConstraint(
            "status IN ('PENDING_SIGNATURE','PENDING_REVIEW','COMPLETED','FAILED','EXPIRED','REVERSED','BLOCKED')",
            name="ck_tx_status",
        ),
        UniqueConstraint("user_id", "idempotency_key", name="uq_tx_idempotency"),
    )


class LedgerEntry(db.Model):
    """Immutable double-entry record. Every transaction has one DEBIT and one CREDIT of equal amount."""
    __tablename__ = "ledger_entries"
    id = db.Column(db.Integer, primary_key=True)
    tx_id = db.Column(db.String(36), db.ForeignKey("transactions.id"), nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey("accounts.id"), nullable=False, index=True)
    direction = db.Column(db.String(6), nullable=False)
    amount_minor = db.Column(db.BigInteger, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="ck_entry_amount_positive"),
        CheckConstraint("direction IN ('DEBIT','CREDIT')", name="ck_entry_direction"),
    )


class Card(db.Model):
    """Debit card metadata. Never stores full PAN or CVV."""
    __tablename__ = "cards"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey("accounts.id"), nullable=False, index=True)
    card_label = db.Column(db.String(60), nullable=False, default="Debit Card")
    network = db.Column(db.String(20), nullable=False, default="Visa")
    card_type = db.Column(db.String(20), nullable=False, default="Debit")
    masked_pan = db.Column(db.String(24), nullable=False)
    last4 = db.Column(db.String(4), nullable=False)
    expiry_month = db.Column(db.Integer, nullable=False)
    expiry_year = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(16), nullable=False, default="ACTIVE")
    daily_limit_minor = db.Column(db.BigInteger, nullable=False, default=10_000_000)  # PKR 100,000.00
    online_enabled = db.Column(db.Boolean, nullable=False, default=True)
    international_enabled = db.Column(db.Boolean, nullable=False, default=False)
    contactless_enabled = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    __table_args__ = (
        CheckConstraint("status IN ('ACTIVE','FROZEN','DEACTIVATED')", name="ck_card_status"),
    )


class AuditLog(db.Model):
    """Hash-chained, append-only audit log."""
    __tablename__ = "audit_log"
    id = db.Column(db.Integer, primary_key=True)
    ts = db.Column(db.DateTime, nullable=False)
    actor_user_id = db.Column(db.Integer)
    event = db.Column(db.String(60), nullable=False, index=True)
    details = db.Column(db.Text, nullable=False)
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)


class OtpChallenge(db.Model):
    """One-time code. Only an HMAC of the code is stored, never the code itself."""
    __tablename__ = "otp_challenges"
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    purpose = db.Column(db.String(24), nullable=False)
    tx_id = db.Column(db.String(36))
    code_hash = db.Column(db.String(64), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    consumed = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class WebAuthnCredential(db.Model):
    """Public half of a platform/passkey authenticator credential."""
    __tablename__ = "webauthn_credentials"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    credential_id = db.Column(db.LargeBinary, nullable=False, unique=True)
    public_key = db.Column(db.LargeBinary, nullable=False)
    sign_count = db.Column(db.Integer, nullable=False, default=0)
    label = db.Column(db.String(60), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class WebAuthnChallenge(db.Model):
    __tablename__ = "webauthn_challenges"
    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)
    purpose = db.Column(db.String(16), nullable=False)  # register | unlock | login | stepup
    challenge = db.Column(db.LargeBinary, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)


class FraudAssessment(db.Model):
    __tablename__ = "fraud_assessments"
    id = db.Column(db.Integer, primary_key=True)
    tx_id = db.Column(db.String(36), db.ForeignKey("transactions.id"), index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    event_type = db.Column(db.String(24), nullable=False)
    rule_score = db.Column(db.Integer, nullable=False, default=0)
    ml_score = db.Column(db.Float)
    combined_score = db.Column(db.Integer, nullable=False, default=0)
    decision = db.Column(db.String(32), nullable=False)
    reasons_json = db.Column(db.Text, nullable=False)
    features_json = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class FraudCase(db.Model):
    __tablename__ = "fraud_cases"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    tx_id = db.Column(db.String(36), db.ForeignKey("transactions.id"), index=True)
    assessment_id = db.Column(db.Integer, db.ForeignKey("fraud_assessments.id"))
    severity = db.Column(db.String(12), nullable=False, default="MEDIUM")
    status = db.Column(db.String(20), nullable=False, default="OPEN")
    summary = db.Column(db.String(240), nullable=False)
    appeal_note = db.Column(db.Text)
    assigned_to = db.Column(db.Integer, db.ForeignKey("users.id"))
    resolution_note = db.Column(db.Text)
    resolved_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    resolved_at = db.Column(db.DateTime)


class SecurityAlert(db.Model):
    __tablename__ = "security_alerts"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    category = db.Column(db.String(50), nullable=False)
    severity = db.Column(db.String(12), nullable=False, default="INFO")
    title = db.Column(db.String(120), nullable=False)
    message = db.Column(db.String(300), nullable=False)
    acknowledged = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class Notification(db.Model):
    __tablename__ = "notifications"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    category = db.Column(db.String(40), nullable=False)
    title = db.Column(db.String(120), nullable=False)
    message = db.Column(db.String(300), nullable=False)
    channel = db.Column(db.String(16), nullable=False, default="in_app")
    is_read = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


class SupportTicket(db.Model):
    __tablename__ = "support_tickets"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    category = db.Column(db.String(32), nullable=False, default="general")
    subject = db.Column(db.String(150), nullable=False)
    message = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default="OPEN")
    staff_reply = db.Column(db.Text)
    handled_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow)


def _immutable(mapper, connection, target):
    raise ValueError(f"{type(target).__name__} rows are immutable")


for _model in (LedgerEntry, AuditLog):
    event.listen(_model, "before_update", _immutable)
    event.listen(_model, "before_delete", _immutable)


class SessionKey(db.Model):
    """Public half of the non-extractable signing key a browser creates for one sign-in session."""
    __tablename__ = "session_keys"
    session_id = db.Column(db.Integer, db.ForeignKey("sessions.id"), primary_key=True)
    public_key = db.Column(db.LargeBinary, nullable=False)  # ECDSA P-256, DER SubjectPublicKeyInfo
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
