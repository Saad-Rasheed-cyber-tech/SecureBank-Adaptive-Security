import os
import threading

import pytest
from sqlalchemy.exc import IntegrityError

from app import ledger, pqc
from app.errors import (AuthError, Conflict, Forbidden, InsufficientFunds, ValidationError)
from app.extensions import db
from app.models import Account, LedgerEntry, Transaction, utcnow
from tests.helpers import (balance, entries, make_account, make_device, make_user, prepared, setup_pair)


def test_successful_transfer_posts_balanced_double_entry(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx, sig = prepared(alice, a, b, "30.00", sk)
    done = ledger.execute_transfer(alice, tx.id, dev.id, sig)
    assert done.status == "COMPLETED"
    assert balance(a) == "70.00" and balance(b) == "30.00"
    rows = entries(tx.id)
    assert sorted(r.direction for r in rows) == ["CREDIT", "DEBIT"]
    assert {r.amount_minor for r in rows} == {3000}
    assert ledger.reconcile()["ok"] is True


def test_insufficient_balance_at_execution_fails_cleanly(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx1, sig1 = prepared(alice, a, b, "80.00", sk)
    tx2, sig2 = prepared(alice, a, b, "80.00", sk)  # both pass the early check
    ledger.execute_transfer(alice, tx1.id, dev.id, sig1)
    with pytest.raises(InsufficientFunds):
        ledger.execute_transfer(alice, tx2.id, dev.id, sig2)
    assert db.session.get(Transaction, tx2.id).status == "FAILED"
    assert entries(tx2.id) == []
    assert balance(a) == "20.00" and balance(b) == "80.00"
    assert ledger.reconcile()["ok"] is True


def test_repeated_submit_never_moves_money_twice(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx, sig = prepared(alice, a, b, "25.00", sk)
    ledger.execute_transfer(alice, tx.id, dev.id, sig)
    again = ledger.execute_transfer(alice, tx.id, dev.id, sig)  # replay of the same signed request
    assert again.status == "COMPLETED"
    assert balance(a) == "75.00" and balance(b) == "25.00"
    assert len(entries(tx.id)) == 2


def test_idempotency_key_returns_same_transaction(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    t1 = ledger.prepare_transfer(alice, a.id, b.account_number, "10.00", "key-12345678")
    t2 = ledger.prepare_transfer(alice, a.id, b.account_number, "10.00", "key-12345678")
    assert t1.id == t2.id
    with pytest.raises(Conflict):
        ledger.prepare_transfer(alice, a.id, b.account_number, "11.00", "key-12345678")


def test_wrong_key_signature_is_rejected_and_nothing_moves(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx = ledger.prepare_transfer(alice, a.id, b.account_number, "30.00")
    _, other_sk = make_device(alice)
    bad_sig = pqc.sign(other_sk, pqc.canonical_payload(tx))
    with pytest.raises(AuthError):
        ledger.execute_transfer(alice, tx.id, dev.id, bad_sig)
    assert db.session.get(Transaction, tx.id).status == "PENDING_SIGNATURE"
    assert entries(tx.id) == [] and balance(a) == "100.00" and balance(b) == "0.00"


@pytest.mark.parametrize("field,old,new", [
    ("amount", b'"amount":"30.00"', b'"amount":"3.00"'),
    ("receiver", None, None),
])
def test_altered_amount_or_receiver_breaks_signature(app, field, old, new):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx = ledger.prepare_transfer(alice, a.id, b.account_number, "30.00")
    payload = pqc.canonical_payload(tx)
    if field == "receiver":
        old, new = b.account_number.encode(), b"QS0000000000"
    assert old in payload
    altered_sig = pqc.sign(sk, payload.replace(old, new))  # signature over a DIFFERENT payload
    with pytest.raises(AuthError):
        ledger.execute_transfer(alice, tx.id, dev.id, altered_sig)
    assert entries(tx.id) == [] and balance(a) == "100.00"


def test_expired_request_is_rejected(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx, sig = prepared(alice, a, b, "30.00", sk)
    tx.expires_at = utcnow().replace(microsecond=0) - __import__("datetime").timedelta(seconds=5)
    db.session.commit()
    with pytest.raises(Conflict) as exc:
        ledger.execute_transfer(alice, tx.id, dev.id, sig)
    assert exc.value.code == "expired"
    assert db.session.get(Transaction, tx.id).status == "EXPIRED"
    assert entries(tx.id) == [] and balance(a) == "100.00"


def test_revoked_device_cannot_authorise(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx, sig = prepared(alice, a, b, "30.00", sk)
    dev.status = "revoked"
    db.session.commit()
    with pytest.raises(Forbidden):
        ledger.execute_transfer(alice, tx.id, dev.id, sig)
    assert balance(a) == "100.00"


def test_unverified_beneficiary_blocks_transfer(app):
    alice = make_user("alice@test.example", "Alice Khan")
    bob = make_user("bob@test.example", "Bob Ahmed")
    a, b = make_account(alice, "50.00"), make_account(bob)
    ben = ledger.add_beneficiary(alice, b.account_number, "Somebody Else")
    assert ben.status == "unverified"
    with pytest.raises(Forbidden):
        ledger.prepare_transfer(alice, a.id, b.account_number, "5.00")


def test_nonce_cannot_be_reused(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    t1 = ledger.prepare_transfer(alice, a.id, b.account_number, "1.00")
    dup = Transaction(user_id=alice.id, from_account_id=a.id, to_account_id=b.id, amount_minor=100,
                      nonce=t1.nonce, expires_at=utcnow())
    db.session.add(dup)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


@pytest.mark.parametrize("bad", ["0", "-5", "abc", "10.005", "1e3", "", " ", "NaN", 10.5, None, "99999999999"])
def test_invalid_amounts_rejected(bad):
    with pytest.raises(ValidationError):
        ledger.to_minor(bad)


def test_amount_parsing_uses_exact_decimals():
    assert ledger.to_minor("0.10") + ledger.to_minor("0.20") == ledger.to_minor("0.30")
    assert ledger.fmt_minor(12345) == "123.45"


def test_failure_during_transfer_rolls_everything_back(app, monkeypatch):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx, sig = prepared(alice, a, b, "30.00", sk)
    real_audit = ledger.audit

    def failing_audit(event, *args, **kwargs):
        if event == "transfer.completed":
            raise RuntimeError("simulated database failure after balances were changed")
        return real_audit(event, *args, **kwargs)

    monkeypatch.setattr(ledger, "audit", failing_audit)
    with pytest.raises(RuntimeError):
        ledger.execute_transfer(alice, tx.id, dev.id, sig)
    monkeypatch.setattr(ledger, "audit", real_audit)
    assert balance(a) == "100.00" and balance(b) == "0.00"
    assert entries(tx.id) == []  # no half-finished debit or credit survives
    assert db.session.get(Transaction, tx.id).status == "PENDING_SIGNATURE"


def test_database_refuses_negative_customer_balance(app):
    alice = make_user("alice@test.example", "Alice Khan")
    acct = make_account(alice)
    acct.balance_minor = -1
    with pytest.raises(IntegrityError):
        db.session.flush()
    db.session.rollback()


def test_ledger_entries_are_immutable(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    entry = LedgerEntry.query.first()
    entry.amount_minor = 1
    with pytest.raises(ValueError):
        db.session.commit()
    db.session.rollback()
    db.session.delete(LedgerEntry.query.first())
    with pytest.raises(ValueError):
        db.session.commit()
    db.session.rollback()


def test_reversal_restores_balances_and_cannot_repeat(app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx, sig = prepared(alice, a, b, "40.00", sk)
    ledger.execute_transfer(alice, tx.id, dev.id, sig)
    rev = ledger.reverse_transaction(make_user("admin2@test.example", "Admin Two", "admin"), tx.id, "customer dispute")
    assert rev.kind == "reversal" and db.session.get(Transaction, tx.id).status == "REVERSED"
    assert balance(a) == "100.00" and balance(b) == "0.00"
    assert ledger.reconcile()["ok"] is True
    with pytest.raises(Conflict):
        ledger.reverse_transaction(make_user("admin3@test.example", "Admin Three", "admin"), tx.id, "again")


@pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"),
                    reason="concurrency test needs PostgreSQL: set TEST_DATABASE_URL to a SEPARATE test database")
def test_concurrent_transfers_cannot_overdraw():
    """Five simultaneous 30.00 transfers from a 100.00 account: at most three may succeed."""
    from app import create_app
    from app.config import TestConfig

    class PgConfig(TestConfig):
        SQLALCHEMY_DATABASE_URI = os.environ["TEST_DATABASE_URL"]

    app = create_app(PgConfig)
    with app.app_context():
        db.drop_all()
        db.create_all()
        alice, bob, a, b, dev, sk = setup_pair("100.00")
        jobs = [prepared(alice, a, b, "30.00", sk) for _ in range(5)]
        ids = [(tx.id, sig) for tx, sig in jobs]
        alice_id, dev_id, a_id, b_id = alice.id, dev.id, a.id, b.id

    outcomes = []

    def worker(tx_id, sig):
        with app.app_context():
            user = db.session.get(__import__("app.models", fromlist=["User"]).User, alice_id)
            try:
                ledger.execute_transfer(user, tx_id, dev_id, sig)
                outcomes.append("ok")
            except InsufficientFunds:
                outcomes.append("insufficient")

    threads = [threading.Thread(target=worker, args=pair) for pair in ids]
    [t.start() for t in threads]
    [t.join() for t in threads]

    with app.app_context():
        assert outcomes.count("ok") == 3 and outcomes.count("insufficient") == 2
        assert db.session.get(Account, a_id).balance_minor == 1000
        assert db.session.get(Account, b_id).balance_minor == 9000
        assert ledger.reconcile()["ok"] is True
        db.session.remove()
        db.drop_all()
