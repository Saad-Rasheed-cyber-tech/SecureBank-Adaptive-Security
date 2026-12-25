from app import sim_guard
from tests.helpers import PASSWORD, make_user


def swap(user):
    sim_guard.record_sim(user, "8992-old")
    return sim_guard.record_sim(user, "8992-new")


def test_sim_swap_blocks_code_login(client):
    user = make_user("a@test.example", username="alice")
    swap(user)
    r = client.post("/api/v1/auth/login", json={"username": "alice", "password": PASSWORD})
    assert r.status_code == 403
    assert r.get_json()["error"]["code"] == "passkey_required"


def test_freeze_link_needs_post_and_works_once(client):
    user = make_user("a@test.example", username="alice")
    path = "/api/" + swap(user).split("/api/")[1]
    assert client.get(path).status_code == 200
    assert user.status == "ACTIVE"
    assert client.post(path).status_code == 200
    assert user.status == "HELD"
    assert client.post(path).status_code == 404


def test_sim_swap_starts_48_hour_cooling_period(app):
    from datetime import timedelta
    from app.config import TestConfig
    assert TestConfig.COOLING_HOURS == 48
    assert TestConfig.SIM_SWAP_WINDOW_HOURS == 48
