import pytest

from app.errors import ValidationError
from app.security import validate_password
from tests.helpers import setup_pair
from tests.test_enterprise_suite import login_hdr


def test_breached_password_is_rejected():
    with pytest.raises(ValidationError):
        validate_password("passwordpassword")


def test_customer_cannot_use_another_customers_account(client):
    alice, bob, a_acct, b_acct, dev, sk = setup_pair()
    hdr, _ = login_hdr(client, "bob")
    r = client.post("/api/v1/transfers/prepare", headers=hdr, json={
        "from_account_id": a_acct.id, "to_account_number": b_acct.account_number, "amount": "1.00"})
    assert r.status_code in (403, 404)


def test_stolen_token_fails_in_another_browser(client):
    setup_pair()
    hdr, _ = login_hdr(client, "alice")
    other = {**hdr, "User-Agent": "attacker-browser"}
    assert client.get("/api/v1/me", headers=other).status_code == 401
