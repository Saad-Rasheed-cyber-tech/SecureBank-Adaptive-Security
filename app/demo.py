"""Demo customers with money and history, for trying transfers locally. Never used in production."""
from datetime import timedelta

from . import ledger
from .extensions import db
from .models import Account, Beneficiary, User, utcnow
from .security import hash_password

DEMO_PASSWORD = "Demo@Bank#2026"
_PEOPLE = [  # username, full name, role, opening balance (paisa), what to try
    ("demo.ali", "Ali Demo", "customer", 20_000_000, "Sender with history. Use this to send money."),
    ("demo.sara", "Sara Demo", "customer", 5_000_000, "Ali has paid her before."),
    ("demo.usman", "Usman Demo", "customer", 1_000_000, "New person. Add as payee to test a hold."),
    ("demo.staff", "Fraud Desk", "fraud_analyst", 0, "Approves or rejects held transfers."),
]


def _move(owner, src, dst, amount, kind, when, note):
    tx = ledger._new_tx(user_id=owner.id, from_account_id=src.id, to_account_id=dst.id, amount_minor=amount,
                        currency="PKR", kind=kind, status="COMPLETED", expires_at=when, completed_at=when,
                        created_at=when, note=note)
    db.session.add(tx)
    db.session.flush()
    ledger._post(tx, src, dst)


def seed_demo():
    """Creates whatever is missing and returns the details shown on the sign-in page."""
    users, accounts = {}, {}
    for username, name, role, balance, _ in _PEOPLE:
        user = User.query.filter_by(username=username).first()
        created = user is None
        if created:
            user = User(username=username, email=f"{username}@securebank.test", full_name=name, role=role,
                        password_hash=hash_password(DEMO_PASSWORD))
            db.session.add(user)
            db.session.commit()
        users[username] = user
        if role != "customer":
            continue
        acct = Account.query.filter_by(user_id=user.id).first() or ledger.create_account(user)
        accounts[username] = acct
        if created:
            cash = ledger._system_account(ledger.SYSTEM_ACCOUNT)
            _move(user, cash, acct, balance, "deposit", utcnow() - timedelta(days=30), "Demo opening balance")
            db.session.commit()

    ali, sara = users["demo.ali"], users["demo.sara"]
    number = accounts["demo.sara"].account_number
    if not Beneficiary.query.filter_by(user_id=ali.id, account_number=number).first():
        ben = ledger.add_beneficiary(ali, number, sara.full_name)
        ben.created_at = utcnow() - timedelta(days=20)
        for days, rupees in ((15, 2000), (10, 3500), (6, 1500), (2, 3000)):
            _move(ali, accounts["demo.ali"], accounts["demo.sara"], rupees * 100, "transfer",
                  utcnow() - timedelta(days=days), "Demo payment")
        db.session.commit()

    return [{"username": u, "password": DEMO_PASSWORD, "about": about,
             "account": accounts[u].account_number if u in accounts else None, "name": name}
            for u, name, _, _, about in _PEOPLE]
