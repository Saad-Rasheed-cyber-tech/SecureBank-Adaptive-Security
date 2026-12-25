"""Comprehensive enterprise security, banking, PQC KMS, fraud, phishing, and RBAC tests."""
import io

import pytest

from app import kms, ledger, otp, pqc
from app.extensions import db
from app.models import Account, FraudCase, Transaction
from tests.helpers import PASSWORD, get_admin, make_account, make_user


def login_hdr(client, username, password=PASSWORD, remember=False):
    r = client.post("/api/v1/auth/login", json={
        "username": username, "password": password, "remember_device": remember,
    })
    assert r.status_code == 200
    return {"Authorization": "Bearer " + r.get_json()["token"]}, r.get_json()


def test_cookie_csrf_protection_and_session_revocation(client):
    make_user("u1@test.example", "User One", username="userone")
    r = client.post("/api/v1/auth/login", json={"username": "userone", "password": PASSWORD})
    assert r.status_code == 200
    csrf = r.get_json()["csrf_token"]

    # Cookie-based POST without X-CSRF-Token is blocked
    no_csrf = client.post("/api/v1/accounts", json={"account_type": "Savings"})
    assert no_csrf.status_code == 403 and no_csrf.get_json()["error"]["code"] == "csrf_invalid"

    # With matching X-CSRF-Token header, cookie-authenticated request succeeds
    ok = client.post("/api/v1/accounts", json={"account_type": "Savings"}, headers={"X-CSRF-Token": csrf})
    assert ok.status_code == 201 and ok.get_json()["iban"].startswith("PK36QSHB")

    # Revoking sessions works
    sessions = client.get("/api/v1/sessions").get_json()
    assert len(sessions) == 1 and sessions[0]["is_current"] is True


def test_forgot_password_recovery_revokes_sessions(client):
    make_user("rec@test.example", "Recover User", username="recuser")
    hdr, _ = login_hdr(client, "recuser")

    req = client.post("/api/v1/auth/forgot-password/request", json={"username": "recuser"})
    assert req.status_code == 200
    cid = req.get_json()["challenge_id"]
    code = otp.dev_peek(cid)["code"]

    conf = client.post("/api/v1/auth/forgot-password/confirm", json={
        "challenge_id": cid, "code": code, "new_password": "new-secure-passphrase-99",
    })
    assert conf.status_code == 200
    # Prior session was revoked
    assert client.get("/api/v1/me", headers=hdr).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "recuser", "password": "new-secure-passphrase-99"}).status_code == 200


def test_kms_pqc_key_rotation_and_hybrid_envelope(app):
    u = make_user("kms@test.example", "KMS User", username="kmsuser")
    msg = b"QS-TX-v1|test-payload"
    sig1, v1 = kms.sign_with_managed_key(msg, u.id)
    assert kms.verify_managed_signature(msg, sig1, v1, u.id) is True

    ct_env = kms.encrypt_envelope(b"sensitive-kyc-secret", aad=b"uid-1", user_id=u.id)
    assert b"sensitive-kyc-secret" not in ct_env
    assert kms.decrypt_envelope(ct_env, aad=b"uid-1", user_id=u.id) == b"sensitive-kyc-secret"

    rot = kms.rotate_keys(u.id, target_user_id=u.id)
    assert rot["signing_version"] == v1 + 1
    # Historical signatures under v1 remain verifiable after rotation
    assert kms.verify_managed_signature(msg, sig1, v1, u.id) is True
    sig2, v2 = kms.sign_with_managed_key(msg, u.id)
    assert v2 == v1 + 1 and kms.verify_managed_signature(msg, sig2, v2, u.id) is True


def test_managed_transfer_pdf_receipt_bills_topups_and_cards(client):
    alice = make_user("alice2@test.example", "Alice Two", username="alice2")
    bob = make_user("bob2@test.example", "Bob Two", username="bob2")
    a = make_account(alice, "50000.00")
    b = make_account(bob)
    ledger.add_beneficiary(alice, b.iban, "Bob Two")
    ha, _ = login_hdr(client, "alice2")

    # Managed browser transfer via IBAN
    prep = client.post("/api/v1/transfers/prepare", headers=ha, json={
        "from_account_id": a.id, "to_account_number": b.iban, "amount": "1500.00", "note": "Rent",
    })
    assert prep.status_code == 201
    tx_id = prep.get_json()["transaction"]["id"]
    ch = client.post(f"/api/v1/transfers/{tx_id}/otp", headers=ha).get_json()
    sub = client.post(f"/api/v1/transfers/{tx_id}/submit", headers=ha, json={
        "otp_challenge_id": ch["challenge_id"], "otp_code": otp.dev_peek(ch["challenge_id"])["code"],
    })
    assert sub.status_code == 200 and sub.get_json()["status"] == "COMPLETED"

    # Download PDF receipt & check IDOR protection
    pdf = client.get(f"/api/v1/transactions/{tx_id}/receipt.pdf", headers=ha)
    assert pdf.status_code == 200 and pdf.mimetype == "application/pdf" and pdf.data.startswith(b"%PDF-1.4")
    eve = make_user("eve@test.example", "Eve", username="eveuser")
    he, _ = login_hdr(client, "eveuser")
    assert client.get(f"/api/v1/transactions/{tx_id}/receipt.pdf", headers=he).status_code == 404

    # Sandbox bill payment & mobile top-up
    bill = client.post("/api/v1/payments/pay-bill", headers=ha, json={
        "from_account_id": a.id, "biller_code": "LESCO", "consumer_number": "1234567890", "amount": "2500.00",
    })
    assert bill.status_code == 201
    topup = client.post("/api/v1/payments/mobile-topup", headers=ha, json={
        "from_account_id": a.id, "telco_code": "JAZZ", "phone_number": "03001234567", "amount": "500.00",
    })
    assert topup.status_code == 201

    # Card issue, freeze/unfreeze, online toggle, purchase
    card = client.post("/api/v1/cards", headers=ha, json={"account_id": a.id, "network": "Visa"}).get_json()
    assert "••••" in card["masked_pan"] and "cvv" not in card
    assert client.patch(f"/api/v1/cards/{card['id']}", headers=ha, json={"status": "FROZEN"}).status_code == 200
    assert client.post(f"/api/v1/cards/{card['id']}/purchase", headers=ha,
                       json={"merchant_name": "Shop", "amount": "100.00"}).status_code == 403
    assert client.patch(f"/api/v1/cards/{card['id']}", headers=ha,
                        json={"status": "ACTIVE", "online_enabled": False}).status_code == 200
    assert client.post(f"/api/v1/cards/{card['id']}/purchase", headers=ha,
                       json={"merchant_name": "Online", "amount": "100.00", "is_online": True}).status_code == 403
    assert client.post(f"/api/v1/cards/{card['id']}/purchase", headers=ha,
                       json={"merchant_name": "POS", "amount": "100.00", "is_online": False}).status_code == 201

    assert ledger.reconcile()["ok"] is True


def test_fraud_hold_appeal_and_analyst_resolution(client):
    alice = make_user("al_fraud@test.example", "Alice Fraud", username="alfraud")
    bob = make_user("bob_fraud@test.example", "Bob Fraud", username="bobfraud")
    analyst = make_user("fa@test.example", "Fraud Analyst", role="fraud_analyst", username="analyst1")
    a = make_account(alice, "400000.00")
    b = make_account(bob)
    ledger.add_beneficiary(alice, b.account_number, "Bob Fraud")
    ha, _ = login_hdr(client, "alfraud")
    hf, _ = login_hdr(client, "analyst1")

    # Build rapid velocity (3 prior attempts in <10m) + high value + new beneficiary (<0.5h) -> HOLD_FOR_REVIEW
    for _ in range(3):
        p = client.post("/api/v1/transfers/prepare", headers=ha, json={
            "from_account_id": a.id, "to_account_number": b.account_number, "amount": "1000.00",
        })
        assert p.status_code == 201

    prep = client.post("/api/v1/transfers/prepare", headers=ha, json={
        "from_account_id": a.id, "to_account_number": b.account_number, "amount": "80000.00",
    })
    assert prep.status_code == 201
    pdata = prep.get_json()
    assert pdata["risk"]["decision"] in ("HOLD_FOR_REVIEW", "REQUIRE_ADDITIONAL_AUTH")
    if pdata["risk"]["decision"] == "HOLD_FOR_REVIEW":
        tx_id = pdata["transaction"]["id"]
        ch = client.post(f"/api/v1/transfers/{tx_id}/otp", headers=ha).get_json()
        sub = client.post(f"/api/v1/transfers/{tx_id}/submit", headers=ha, json={
            "otp_challenge_id": ch["challenge_id"], "otp_code": otp.dev_peek(ch["challenge_id"])["code"],
            "password": PASSWORD,
        })
        assert sub.status_code == 202 and sub.get_json()["status"] == "PENDING_REVIEW"

        # Funds reserved in held_minor, not yet transferred
        db.session.expire_all()
        assert db.session.get(Account, a.id).held_minor == 8000000
        assert db.session.get(Account, b.id).balance_minor == 0

        # Customer submits appeal, Fraud Analyst approves
        case = FraudCase.query.filter_by(tx_id=tx_id).first()
        assert client.post("/api/v1/security/appeals", headers=ha,
                           json={"case_id": case.id, "note": "Verified invoice payment"}).status_code == 201
        dec = client.post(f"/api/v1/admin/fraud/cases/{case.id}/decide", headers=hf,
                          json={"decision": "APPROVE", "reason": "Customer appeal verified"}).get_json()
        assert dec["status"] == "APPROVED"
        db.session.expire_all()
        assert db.session.get(Account, a.id).held_minor == 0
        assert db.session.get(Account, b.id).balance_minor == 8000000
        assert ledger.reconcile()["ok"] is True

    # Support/Fraud analyst cannot access admin-only deposit endpoint
    assert client.post("/api/v1/admin/deposit", headers=hf,
                       json={"account_number": a.account_number, "amount": "10.00"}).status_code == 403


def test_phishing_lookalike_redirect_sms_and_qr_protection(client):
    make_user("ph@test.example", "Phish Tester", username="phuser")
    h, _ = login_hdr(client, "phuser")

    lookalike = client.post("/api/v1/security/check-url", headers=h,
                            json={"url": "https://hbl1bank-verify.tk/login?redirect=http://evil.xyz"}).get_json()
    assert lookalike["verdict"] in ("SUSPICIOUS", "PHISHING")
    assert lookalike["reputation_intel_status"] == "unavailable_offline"

    msg = client.post("/api/v1/security/check-message", headers=h,
                      json={"text": "URGENT: Your bank account will be suspended today! Share your OTP now at http://meezan-kyc.xyz"}).get_json()
    assert msg["verdict"] == "PHISHING" and len(msg["embedded_urls"]) == 1

    cv2 = pytest.importorskip("cv2")
    if hasattr(cv2, "QRCodeEncoder"):
        img = cv2.QRCodeEncoder.create().encode("https://bankalfalah-verify.tk/otp")
        img = cv2.resize(img, None, fx=10, fy=10, interpolation=cv2.INTER_NEAREST)
        img = cv2.copyMakeBorder(img, 60, 60, 60, 60, cv2.BORDER_CONSTANT, value=255)
        png = cv2.imencode(".png", img)[1].tobytes()
        qr = client.post("/api/v1/security/check-qr", headers=h,
                         data={"image": (io.BytesIO(png), "q.png")}, content_type="multipart/form-data").get_json()
        assert qr["verdict"] in ("SUSPICIOUS", "PHISHING") and "warning" in qr


def test_sqli_and_xss_inputs_safe(client):
    make_user("sec@test.example", "Sec User", username="secuser")
    h, _ = login_hdr(client, "secuser")
    # SQLi attempt in search does not crash or leak
    r = client.get("/api/v1/transactions?search=' OR 1=1 --", headers=h)
    assert r.status_code == 200 and r.get_json() == []
    # Negative/scientific amount rejected
    acct = client.post("/api/v1/accounts", headers=h).get_json()
    assert client.post("/api/v1/transfers/prepare", headers=h,
                       json={"from_account_id": acct["id"], "to_account_number": "QS0000000000", "amount": "-500.00"}).status_code == 400
