import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from app import otp
from app.demo import DEMO_PASSWORD, seed_demo
from app.extensions import db
from app.models import Account, User, WebAuthnCredential


def login(client, username):
    r = client.post("/api/v1/auth/login", json={"username": username, "password": DEMO_PASSWORD}).get_json()
    return {"Authorization": "Bearer " + r["token"]}


def account(username):
    return Account.query.filter_by(user_id=User.query.filter_by(username=username).first().id).first()


def prepare(client, hdr, to, amount):
    r = client.post("/api/v1/transfers/prepare", headers=hdr, json={
        "from_account_id": account("demo.ali").id, "to_account_number": account(to).account_number, "amount": amount})
    assert r.status_code == 201, r.get_json()
    return r.get_json()


def submit(client, hdr, tx_id, **extra):
    ch = client.post(f"/api/v1/transfers/{tx_id}/otp", headers=hdr).get_json()
    return client.post(f"/api/v1/transfers/{tx_id}/submit", headers=hdr, json={
        "otp_challenge_id": ch["challenge_id"], "otp_code": otp.dev_peek(ch["challenge_id"])["code"], **extra})


def add_usman(client, hdr):
    r = client.post("/api/v1/beneficiaries", headers=hdr,
                    json={"account_number": account("demo.usman").account_number, "name": "Usman Demo"})
    assert r.status_code == 201, r.get_json()


def test_demo_seed_is_repeatable(app):
    seed_demo()
    seed_demo()
    assert account("demo.ali").balance_minor == 19_000_000  # 200,000 minus 10,000 history


def test_risk_levels_and_enforced_stepup(app, client):
    seed_demo()
    hdr = login(client, "demo.ali")
    assert prepare(client, hdr, "demo.sara", "2000.00")["risk"]["decision"] == "ALLOW"

    big = prepare(client, hdr, "demo.sara", "60000.00")
    assert big["risk"]["decision"] == "REQUIRE_ADDITIONAL_AUTH"
    tx = big["transaction"]["id"]
    assert submit(client, hdr, tx).status_code == 400  # code alone is not enough
    assert submit(client, hdr, tx, password="wrong-password-123").status_code == 400
    assert submit(client, hdr, tx, password=DEMO_PASSWORD).get_json()["status"] == "COMPLETED"

    add_usman(client, hdr)
    new = prepare(client, hdr, "demo.usman", "50000.00")
    assert new["risk"]["decision"] == "HOLD_FOR_REVIEW"
    r = submit(client, hdr, new["transaction"]["id"], password=DEMO_PASSWORD)
    assert r.status_code == 202 and r.get_json()["status"] == "PENDING_REVIEW"


def test_emptying_the_account_to_a_new_person_is_not_allowed_through(app, client):
    seed_demo()
    hdr = login(client, "demo.ali")
    add_usman(client, hdr)
    r = client.post("/api/v1/transfers/prepare", headers=hdr, json={
        "from_account_id": account("demo.ali").id, "to_account_number": account("demo.usman").account_number,
        "amount": "190000.00"})
    assert r.status_code == 403 or r.get_json()["risk"]["decision"] == "HOLD_FOR_REVIEW"


def test_client_signature_rejects_tampering_and_reuse(app, client):
    app.config["REQUIRE_CLIENT_SIGNATURE"] = True
    seed_demo()
    hdr = login(client, "demo.ali")
    first = prepare(client, hdr, "demo.sara", "1000.00")
    assert submit(client, hdr, first["transaction"]["id"]).status_code == 401  # unsigned

    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    body = {"public_key": base64.b64encode(pub).decode()}
    assert client.post("/api/v1/security/session-key", headers=hdr, json=body).status_code == 201
    assert client.post("/api/v1/security/session-key", headers=hdr, json=body).status_code == 409

    def sign(payload):
        r, s = decode_dss_signature(key.sign(payload.encode(), ec.ECDSA(hashes.SHA256())))
        return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()

    second = prepare(client, hdr, "demo.sara", "1000.00")
    tx = second["transaction"]["id"]
    tampered = second["canonical_payload"].replace('"1000.00"', '"10.00"')
    assert submit(client, hdr, tx, client_signature=sign(tampered)).status_code == 400
    replayed = sign(first["canonical_payload"])
    assert submit(client, hdr, tx, client_signature=replayed).status_code == 400
    ok = submit(client, hdr, tx, client_signature=sign(second["canonical_payload"]))
    assert ok.get_json()["status"] == "COMPLETED"


def test_passkey_preference_sends_no_code(app, client):
    seed_demo()
    app.config["MFA_ON_LOGIN"] = True
    user = User.query.filter_by(username="demo.ali").first()
    db.session.add(WebAuthnCredential(user_id=user.id, credential_id=b"cred-1", public_key=b"x", sign_count=0, label="t"))
    user.preferred_mfa = "passkey"
    db.session.commit()
    r = client.post("/api/v1/auth/login", json={"username": "demo.ali", "password": DEMO_PASSWORD}).get_json()
    assert r["status"] == "passkey_required" and "token" not in r
    bad = client.post("/api/v1/auth/passkey/second-factor",
                      json={"challenge_id": r["challenge_id"], "credential": {"id": "nope"}})
    assert bad.status_code == 401


def test_first_payment_to_verified_beneficiary_always_requires_stepup(app, client):
    seed_demo()
    hdr = login(client, "demo.ali")
    add_usman(client, hdr)
    prepared = prepare(client, hdr, "demo.usman", "1000.00")
    assert prepared["risk"]["decision"] in ("REQUIRE_ADDITIONAL_AUTH", "HOLD_FOR_REVIEW")
    assert prepared["risk"]["requires_stepup"] is True
    assert any("First transfer" in reason for reason in prepared["risk"]["reasons"])


def test_new_device_is_read_only_until_old_trusted_device_approves(app, client):
    seed_demo()
    first = client.post("/api/v1/auth/login", json={
        "username": "demo.ali", "password": DEMO_PASSWORD, "remember_device": True,
    })
    assert first.status_code == 200, first.get_json()
    old_hdr = {"Authorization": "Bearer " + first.get_json()["token"]}

    new_client = app.test_client()
    new_login = new_client.post("/api/v1/auth/login", json={
        "username": "demo.ali", "password": DEMO_PASSWORD, "remember_device": True,
    })
    assert new_login.status_code == 200, new_login.get_json()
    challenge = new_login.get_json()
    assert challenge["status"] == "mfa_required"
    verified = new_client.post("/api/v1/auth/login/verify", json={
        "challenge_id": challenge["challenge_id"],
        "code": otp.dev_peek(challenge["challenge_id"])["code"],
        "remember_device": True,
    })
    assert verified.status_code == 200, verified.get_json()
    assert verified.get_json()["device_approval_required"] is True
    new_hdr = {"Authorization": "Bearer " + verified.get_json()["token"]}

    denied = new_client.post("/api/v1/beneficiaries", headers=new_hdr, json={
        "account_number": account("demo.usman").account_number, "name": "Usman Demo",
    })
    assert denied.status_code == 403
    assert denied.get_json()["error"]["code"] == "device_approval_required"

    pending = client.get("/api/v1/security/trusted-devices", headers=old_hdr).get_json()
    request = next(item for item in pending if not item["approved"])
    approved = client.post(f"/api/v1/security/trusted-devices/{request['id']}/approve",
                           headers=old_hdr, json={})
    assert approved.status_code == 200, approved.get_json()

    allowed = new_client.post("/api/v1/beneficiaries", headers=new_hdr, json={
        "account_number": account("demo.usman").account_number, "name": "Usman Demo",
    })
    assert allowed.status_code == 201, allowed.get_json()
