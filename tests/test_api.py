import base64

from sqlalchemy import text

from app import otp, pqc
from app.audit import verify_chain
from app.extensions import db
from app.models import AuditLog
from tests.helpers import PASSWORD, make_account, make_user, username_from_email

B64 = lambda b: base64.b64encode(b).decode()


def register(client, email, name="Test User", username=None):
    uname = username or username_from_email(email)
    return client.post("/api/v1/auth/register", json={
        "username": uname, "email": email, "full_name": name, "password": PASSWORD,
    })


def login(client, username_or_email, password=PASSWORD):
    uname = username_from_email(username_or_email) if "@" in username_or_email else username_or_email
    return client.post("/api/v1/auth/login", json={"username": uname, "password": password})


def token_for(client, email, name="Test User", username=None):
    register(client, email, name, username=username)
    return {"Authorization": "Bearer " + login(client, username or email).get_json()["token"]}


def test_register_login_logout_flow(client):
    assert register(client, "a@test.example", username="alice1").status_code == 201
    # Email-only login payload is rejected per requirement
    assert client.post("/api/v1/auth/login", json={"email": "a@test.example", "password": PASSWORD}).status_code == 400
    assert client.post("/api/v1/auth/login", json={"username": "a@test.example", "password": PASSWORD}).status_code == 400

    r = login(client, "alice1")
    assert r.status_code == 200
    headers = {"Authorization": "Bearer " + r.get_json()["token"]}
    assert client.get("/api/v1/me", headers=headers).status_code == 200
    assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/v1/me", headers=headers).status_code == 401


def test_weak_password_and_bad_email_rejected(client):
    r = client.post("/api/v1/auth/register", json={"username": "u11", "email": "a@test.example", "full_name": "A", "password": "short"})
    assert r.status_code == 400
    r = client.post("/api/v1/auth/register", json={"username": "u11", "email": "not-an-email", "full_name": "A", "password": PASSWORD})
    assert r.status_code == 400


def test_lockout_after_repeated_failures(client):
    register(client, "a@test.example", username="lockuser")
    for _ in range(5):
        assert login(client, "lockuser", "wrong-password-123").status_code == 401
    assert login(client, "lockuser").status_code == 401


def test_missing_or_garbage_token_is_rejected(client):
    assert client.get("/api/v1/accounts").status_code == 401
    assert client.get("/api/v1/accounts", headers={"Authorization": "Bearer nonsense"}).status_code == 401


def test_customer_cannot_use_admin_endpoints_and_attempt_is_audited(client):
    h = token_for(client, "a@test.example", username="cust1")
    assert client.get("/api/v1/admin/reconcile", headers=h).status_code == 403
    assert client.post("/api/v1/admin/deposit", headers=h, json={"account_number": "x", "amount": "1.00"}).status_code == 403
    assert AuditLog.query.filter_by(event="access.denied").count() == 2


def test_customer_cannot_see_or_use_another_customers_accounts(client):
    ha = token_for(client, "alice@test.example", "Alice Khan", username="alicek")
    hb = token_for(client, "bob@test.example", "Bob Ahmed", username="boba")
    acct = client.post("/api/v1/accounts", headers=ha).get_json()
    assert client.get("/api/v1/accounts", headers=hb).get_json() == []
    r = client.post("/api/v1/transfers/prepare", headers=hb,
                    json={"from_account_id": acct["id"], "to_account_number": "QS0000000000", "amount": "1.00"})
    assert r.status_code == 404


def test_full_signed_transfer_over_the_api(client):
    make_user("admin@test.example", "Admin", "admin", username="admin")
    ha = token_for(client, "alice@test.example", "Alice Khan", username="alice")
    hb = token_for(client, "bob@test.example", "Bob Ahmed", username="bob")
    hadm = {"Authorization": "Bearer " + login(client, "admin").get_json()["token"]}
    a = client.post("/api/v1/accounts", headers=ha).get_json()
    b = client.post("/api/v1/accounts", headers=hb).get_json()
    assert client.post("/api/v1/admin/deposit", headers=hadm,
                       json={"account_number": a["account_number"], "amount": "500.00"}).status_code == 201

    ben = client.post("/api/v1/beneficiaries", headers=ha,
                      json={"account_number": b["account_number"], "name": "Bob Ahmed"}).get_json()
    assert ben["status"] == "verified"

    pk, sk = pqc.generate_signing_keypair()
    alice_id = client.get("/api/v1/me", headers=ha).get_json()["id"]
    bad = client.post("/api/v1/devices", headers=ha, json={
        "name": "phone", "public_key": B64(pk), "proof": B64(pqc.sign(sk, b"wrong message"))})
    assert bad.status_code == 401
    ok = client.post("/api/v1/devices", headers=ha, json={
        "name": "phone", "public_key": B64(pk), "proof": B64(pqc.sign(sk, pqc.registration_message(alice_id, "phone")))})
    assert ok.status_code == 201
    device_id = ok.get_json()["id"]

    prep = client.post("/api/v1/transfers/prepare", headers=ha, json={
        "from_account_id": a["id"], "to_account_number": b["account_number"], "amount": "125.50",
        "idempotency_key": "demo-key-0001"})
    assert prep.status_code == 201
    data = prep.get_json()
    sig = pqc.sign(sk, data["canonical_payload"].encode())
    tx_id = data["transaction"]["id"]

    def fresh_otp():
        r = client.post(f"/api/v1/transfers/{tx_id}/otp", headers=ha)
        assert r.status_code == 201
        c = r.get_json()
        return c["challenge_id"], otp.dev_peek(c["challenge_id"])["code"]

    no_otp = client.post(f"/api/v1/transfers/{tx_id}/submit", headers=ha,
                         json={"device_id": device_id, "signature": B64(sig)})
    assert no_otp.status_code == 400

    cid, code = fresh_otp()
    forged = client.post(f"/api/v1/transfers/{tx_id}/submit", headers=ha, json={
        "device_id": device_id, "signature": B64(b"\x00" * pqc.SIGNATURE_SIZE),
        "otp_challenge_id": cid, "otp_code": code})
    assert forged.status_code == 401
    assert client.get("/api/v1/accounts", headers=ha).get_json()[0]["balance"] == "500.00"

    cid, code = fresh_otp()
    done = client.post(f"/api/v1/transfers/{tx_id}/submit", headers=ha, json={
        "device_id": device_id, "signature": B64(sig), "otp_challenge_id": cid, "otp_code": code})
    assert done.status_code == 200 and done.get_json()["status"] == "COMPLETED"
    again = client.post(f"/api/v1/transfers/{tx_id}/submit", headers=ha,
                        json={"device_id": device_id, "signature": B64(sig)})
    assert again.status_code == 200

    assert client.get("/api/v1/accounts", headers=ha).get_json()[0]["balance"] == "374.50"
    assert client.get("/api/v1/accounts", headers=hb).get_json()[0]["balance"] == "125.50"
    assert len(client.get("/api/v1/transactions", headers=hb).get_json()) == 1
    rec = client.get("/api/v1/admin/reconcile", headers=hadm).get_json()
    assert rec["ok"] is True
    assert client.get("/api/v1/admin/audit/verify", headers=hadm).get_json()["ok"] is True


def test_amount_must_be_a_string(client):
    h = token_for(client, "a@test.example", username="amtuser")
    acct = client.post("/api/v1/accounts", headers=h).get_json()
    r = client.post("/api/v1/transfers/prepare", headers=h,
                    json={"from_account_id": acct["id"], "to_account_number": "QS0000000000", "amount": 10.5})
    assert r.status_code == 400


def test_audit_chain_detects_tampering(app):
    u = make_user("a@test.example", username="auduser")
    make_account(u)
    assert verify_chain()["ok"] is True
    db.session.execute(text("UPDATE audit_log SET details = '{\"forged\": true}' WHERE id = 1"))
    db.session.commit()
    result = verify_chain()
    assert result["ok"] is False and result["broken_at_id"] == 1


def test_device_list_and_revoke(client):
    h = token_for(client, "alice@test.example", "Alice Khan", username="alicedev")
    uid = client.get("/api/v1/me", headers=h).get_json()["id"]
    pk, sk = pqc.generate_signing_keypair()
    proof = B64(pqc.sign(sk, pqc.registration_message(uid, "phone")))
    dev = client.post("/api/v1/devices", headers=h, json={"name": "phone", "public_key": B64(pk), "proof": proof}).get_json()
    assert client.get("/api/v1/devices", headers=h).get_json()[0]["status"] == "active"
    assert client.delete(f"/api/v1/devices/{dev['id']}", headers=h).status_code == 200
    assert client.get("/api/v1/devices", headers=h).get_json()[0]["status"] == "revoked"
    other = token_for(client, "bob@test.example", "Bob Ahmed", username="bobdev")
    assert client.delete(f"/api/v1/devices/{dev['id']}", headers=other).status_code == 404


def test_statement_matches_the_ledger_and_is_private(client, app):
    from app import ledger
    from tests.helpers import prepared, setup_pair
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    tx, sig = prepared(alice, a, b, "30.00", sk)
    ledger.execute_transfer(alice, tx.id, dev.id, sig)
    ha = {"Authorization": "Bearer " + login(client, "alice").get_json()["token"]}
    st = client.get(f"/api/v1/accounts/{a.id}/statement", headers=ha).get_json()
    assert [r["description"][:8] for r in st["rows"]] == ["Deposit", "Transfer"]
    assert st["rows"][0]["balance"] == "100.00" and st["rows"][1]["balance"] == "70.00"
    assert st["opening_balance"] == "0.00" and st["closing_balance"] == st["current_balance"] == "70.00"
    csv_resp = client.get(f"/api/v1/accounts/{a.id}/statement?format=csv", headers=ha)
    assert csv_resp.mimetype == "text/csv" and csv_resp.get_data(as_text=True).startswith("Date,Reference,Description")
    assert client.get(f"/api/v1/accounts/{a.id}/statement?from=not-a-date", headers=ha).status_code == 400
    hb = {"Authorization": "Bearer " + login(client, "bob").get_json()["token"]}
    assert client.get(f"/api/v1/accounts/{a.id}/statement", headers=hb).status_code == 404


def test_change_password(client):
    h = token_for(client, "a@test.example", username="pwuser")
    new = "a-brand-new-passphrase"
    assert client.post("/api/v1/auth/change-password", headers=h, json={"current_password": "wrong-password-1", "new_password": new}).status_code == 401
    assert client.post("/api/v1/auth/change-password", headers=h, json={"current_password": PASSWORD, "new_password": "short"}).status_code == 400
    assert client.post("/api/v1/auth/change-password", headers=h, json={"current_password": PASSWORD, "new_password": new}).status_code == 200
    assert login(client, "pwuser", PASSWORD).status_code == 401
    assert login(client, "pwuser", new).status_code == 200
