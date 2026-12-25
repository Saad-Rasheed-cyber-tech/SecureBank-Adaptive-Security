import re

from app import ledger, pqc
from app.extensions import db
from app.models import Account, Device, LedgerEntry, User
from app.security import hash_password

PASSWORD = "correct-horse-battery"


def username_from_email(email: str) -> str:
    base = re.sub(r"[^a-z0-9._-]", "", email.split("@")[0].lower())
    return base if len(base) >= 3 else (base + "usr")[:12]


def make_user(email, name="Test User", role="customer", username=None):
    uname = (username or username_from_email(email)).lower()
    u = User(username=uname, email=email, full_name=name, role=role, password_hash=hash_password(PASSWORD))
    db.session.add(u)
    db.session.commit()
    return u


def get_admin():
    admin = User.query.filter_by(role="admin").first()
    return admin or make_user("admin@test.example", "Admin", "admin", username="admin")


def make_account(user, balance=None):
    acct = ledger.create_account(user)
    if balance:
        ledger.deposit(get_admin(), acct.account_number, balance)
    return acct


def make_device(user):
    pk, sk = pqc.generate_signing_keypair()
    dev = Device(user_id=user.id, name="test device", public_key=pk, key_id=pqc.key_id(pk))
    db.session.add(dev)
    db.session.commit()
    return dev, sk


def add_verified_beneficiary(owner, target_account, holder):
    ben = ledger.add_beneficiary(owner, target_account.account_number, holder.full_name)
    assert ben.status == "verified"


def prepared(owner, src, dst, amount, sk):
    tx = ledger.prepare_transfer(owner, src.id, dst.account_number, amount)
    return tx, pqc.sign(sk, pqc.canonical_payload(tx))


def balance(acct):
    db.session.refresh(acct)
    return ledger.fmt_minor(acct.balance_minor)


def entries(tx_id):
    return LedgerEntry.query.filter_by(tx_id=tx_id).all()


def setup_pair(alice_balance="100.00"):
    """Alice (funded) and Bob, with Bob as Alice's verified beneficiary and one trusted device for Alice."""
    alice = make_user("alice@test.example", "Alice Khan", username="alice")
    bob = make_user("bob@test.example", "Bob Ahmed", username="bob")
    a_acct = make_account(alice, alice_balance)
    b_acct = make_account(bob)
    add_verified_beneficiary(alice, b_acct, bob)
    dev, sk = make_device(alice)
    return alice, bob, a_acct, b_acct, dev, sk
