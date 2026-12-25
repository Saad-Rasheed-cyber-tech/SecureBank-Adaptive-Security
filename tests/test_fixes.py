from app import otp
from app.extensions import db
from tests.helpers import make_user

RESET = "/api/v1/auth/forgot-password/request"
CONFIRM = "/api/v1/auth/forgot-password/confirm"


def test_dev_inbox_is_closed_to_other_computers(client):
    make_user("a@test.example", username="alice")
    cid = client.post(RESET, json={"username": "alice"}).get_json()["challenge_id"]
    other = {"REMOTE_ADDR": "203.0.113.9"}
    assert client.get(f"/api/v1/dev/inbox/{cid}", environ_base=other).status_code == 404
    assert client.get(f"/api/v1/dev/inbox/{cid}").status_code == 200


def test_forwarded_header_does_not_bypass_rate_limit(client):
    codes = [client.post(RESET, json={"username": "nobody"},
                         headers={"X-Forwarded-For": f"10.0.0.{i}"}).status_code for i in range(11)]
    assert codes[-1] == 429


def test_wrong_reset_codes_do_not_hold_the_account(client):
    user = make_user("a@test.example", username="alice")
    cid = client.post(RESET, json={"username": "alice"}).get_json()["challenge_id"]
    wrong = "000000" if otp.dev_peek(cid)["code"] != "000000" else "111111"
    for _ in range(3):
        r = client.post(CONFIRM, json={"challenge_id": cid, "code": wrong,
                                       "new_password": "another-long-passphrase"})
        assert r.status_code == 401
    db.session.refresh(user)
    assert user.status != "HELD"


def test_reset_reply_does_not_reveal_usernames(client):
    make_user("a@test.example", username="alice")
    real = client.post(RESET, json={"username": "alice"}).get_json()
    fake = client.post(RESET, json={"username": "nobody"}).get_json()
    assert real.keys() == fake.keys()


def test_password_reset_keeps_passkey_preference(client):
    user = make_user("a@test.example", username="alice")
    user.preferred_mfa = "passkey"
    db.session.commit()
    cid = client.post(RESET, json={"username": "alice"}).get_json()["challenge_id"]
    r = client.post(CONFIRM, json={"challenge_id": cid, "code": otp.dev_peek(cid)["code"],
                                   "new_password": "another-long-passphrase"})
    assert r.status_code == 200
    db.session.refresh(user)
    assert user.preferred_mfa == "passkey"
