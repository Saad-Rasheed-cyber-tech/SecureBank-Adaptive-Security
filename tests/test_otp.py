"""One-time codes, multi-factor login, account hold and unlock."""
import pytest

from app import ledger, otp
from app.errors import AccountHeld, AuthError
from app.extensions import db
from app.models import Account, OtpChallenge, User, utcnow
from tests.helpers import PASSWORD, get_admin, make_user, setup_pair, username_from_email


def code_for(challenge):
    return otp.dev_peek(challenge["challenge_id"])["code"]


def api_login(client, username_or_email, password=PASSWORD):
    uname = username_from_email(username_or_email) if "@" in username_or_email else username_or_email
    return client.post("/api/v1/auth/login", json={"username": uname, "password": password})


def test_code_is_hashed_ttl_matches_config_and_works_once(app):
    user = make_user("a@test.example")
    ch = otp.issue(user, "login")
    assert ch["expires_in_seconds"] == app.config["OTP_TTL_SECONDS"]
    code = code_for(ch)
    row = db.session.get(OtpChallenge, ch["challenge_id"])
    assert code not in (row.code_hash, row.id) and len(row.code_hash) == 64
    assert otp.verify(ch["challenge_id"], code, "login").id == user.id
    with pytest.raises(AuthError):
        otp.verify(ch["challenge_id"], code, "login")


def test_expired_code_is_rejected(app):
    user = make_user("a@test.example")
    ch = otp.issue(user, "login")
    code = code_for(ch)
    row = db.session.get(OtpChallenge, ch["challenge_id"])
    row.expires_at = utcnow().replace(microsecond=0) - __import__("datetime").timedelta(seconds=1)
    db.session.commit()
    with pytest.raises(AuthError) as exc:
        otp.verify(ch["challenge_id"], code, "login")
    assert exc.value.code == "otp_expired"


def test_code_for_one_purpose_or_transaction_cannot_be_reused_elsewhere(app):
    user = make_user("a@test.example")
    ch = otp.issue(user, "login")
    with pytest.raises(AuthError):
        otp.verify(ch["challenge_id"], code_for(ch), "transfer", tx_id="some-tx")
    ch2 = otp.issue(user, "transfer", tx_id="tx-A")
    with pytest.raises(AuthError):
        otp.verify(ch2["challenge_id"], code_for(ch2), "transfer", tx_id="tx-B")


def test_new_code_replaces_the_old_one(app):
    user = make_user("a@test.example")
    first = otp.issue(user, "login")
    old_code = code_for(first)
    otp.issue(user, "login")
    with pytest.raises(AuthError):
        otp.verify(first["challenge_id"], old_code, "login")


def test_three_wrong_codes_hold_the_account(app):
    user = make_user("a@test.example")
    ch = otp.issue(user, "login")
    good = code_for(ch)
    wrong = "000000" if good != "000000" else "111111"
    for expected_left in (2, 1):
        with pytest.raises(AuthError) as exc:
            otp.verify(ch["challenge_id"], wrong, "login")
        assert f"{expected_left} attempt" in str(exc.value)
    with pytest.raises(AccountHeld):
        otp.verify(ch["challenge_id"], wrong, "login")
    db.session.refresh(user)
    assert user.status == "HELD" and user.hold_reason == "otp_failed_3_times"
    with pytest.raises(AccountHeld):
        otp.verify(ch["challenge_id"], good, "login")


def test_failures_accumulate_across_new_codes_and_success_resets_them(app):
    user = make_user("a@test.example")
    for _ in range(2):
        ch = otp.issue(user, "login")
        with pytest.raises(AuthError):
            otp.verify(ch["challenge_id"], "abcdef", "login")
    ch = otp.issue(user, "login")
    otp.verify(ch["challenge_id"], code_for(ch), "login")
    db.session.refresh(user)
    assert user.otp_failures == 0 and user.status == "ACTIVE"


def test_login_requires_the_code_when_mfa_is_on(client, app):
    app.config["MFA_ON_LOGIN"] = True
    make_user("a@test.example", username="mfauser")
    step1 = api_login(client, "mfauser").get_json()
    assert step1["status"] == "mfa_required" and "token" not in step1
    bad = client.post("/api/v1/auth/login/verify", json={"challenge_id": step1["challenge_id"], "code": "000000"})
    assert bad.status_code in (401, 423) and "token" not in bad.get_json()
    step1 = api_login(client, "mfauser").get_json()
    code = client.get(f"/api/v1/dev/inbox/{step1['challenge_id']}").get_json()["code"]
    ok = client.post("/api/v1/auth/login/verify", json={"challenge_id": step1["challenge_id"], "code": code})
    assert ok.status_code == 200 and ok.get_json()["status"] == "ok"
    me = client.get("/api/v1/me", headers={"Authorization": "Bearer " + ok.get_json()["token"]})
    assert me.status_code == 200 and me.get_json()["mfa_on_login"] is True


def test_held_account_full_flow_over_the_api(client, app):
    alice, bob, a, b, dev, sk = setup_pair("100.00")
    admin = get_admin()
    token = api_login(client, "alice").get_json()["token"]
    h = {"Authorization": "Bearer " + token}
    tx = client.post("/api/v1/transfers/prepare", headers=h, json={
        "from_account_id": a.id, "to_account_number": b.account_number, "amount": "10.00"}).get_json()
    tx_id = tx["transaction"]["id"]
    sig = __import__("base64").b64encode(b"\x00" * 3309).decode()
    last = None
    for _ in range(3):
        cid = client.post(f"/api/v1/transfers/{tx_id}/otp", headers=h)
        if cid.status_code != 201:
            break
        last = client.post(f"/api/v1/transfers/{tx_id}/submit", headers=h, json={
            "device_id": dev.id, "signature": sig, "otp_challenge_id": cid.get_json()["challenge_id"],
            "otp_code": "abcdef"})
    assert last.status_code == 423
    assert client.get("/api/v1/accounts", headers=h).status_code == 401
    db.session.expire_all()
    assert db.session.get(User, alice.id).status == "HELD"
    assert ledger.reconcile()["ok"] is True and db.session.get(Account, a.id).balance_minor == 10000

    held = api_login(client, "alice").get_json()
    assert held["status"] == "held"
    uh = {"Authorization": "Bearer " + held["token"]}
    assert client.get("/api/v1/accounts", headers=uh).status_code == 401
    fake = client.post("/api/v1/unlock/verify", headers=uh, json={"credential": {"id": "AAAA", "response": {}}})
    assert fake.status_code in (401, 404, 503)
    db.session.expire_all()
    assert db.session.get(User, alice.id).status == "HELD"

    adm = {"Authorization": "Bearer " + api_login(client, admin.username).get_json()["token"]}
    listing = client.get("/api/v1/admin/users?status=HELD", headers=adm).get_json()
    assert [u["email"] for u in listing] == ["alice@test.example"]
    assert client.post(f"/api/v1/admin/users/{alice.id}/unlock", headers=adm, json={"reason": "identity checked"}).status_code == 200
    assert api_login(client, "alice").get_json()["status"] == "ok"


def test_dev_inbox_is_closed_when_real_delivery_is_selected(client, app):
    user = make_user("a@test.example")
    ch = otp.issue(user, "login")
    app.config["OTP_DELIVERY"] = "smtp"
    assert client.get(f"/api/v1/dev/inbox/{ch['challenge_id']}").status_code == 404
    with pytest.raises(Exception) as exc:
        otp.issue(user, "login")
    assert getattr(exc.value, "code", "") == "otp_delivery_unavailable"
