import pytest

from app import _validate_production_config


def _production_config(**overrides):
    cfg = {
        "ENV": "production",
        "SECRET_KEY": "s" * 48,
        "KEK_SECRET": "k" * 48,
        "COOKIE_SECURE": True,
        "OTP_DELIVERY": "smtp",
        "ALLOW_TEST_DEPOSITS": False,
        "ALLOW_HEURISTIC_SCAN_FALLBACK": False,
        "REDIS_URL": "redis://localhost:6379/0",
        "PUBLIC_BASE_URL": "https://bank.example.com",
        "WEBAUTHN_ORIGIN": "https://bank.example.com",
        "CORS_ALLOWED_ORIGINS": ["https://bank.example.com"],
    }
    cfg.update(overrides)
    return cfg


def test_valid_production_configuration_passes():
    _validate_production_config(_production_config())


@pytest.mark.parametrize("override", [
    {"COOKIE_SECURE": False},
    {"OTP_DELIVERY": "dev_inbox"},
    {"ALLOW_TEST_DEPOSITS": True},
    {"ALLOW_HEURISTIC_SCAN_FALLBACK": True},
    {"REDIS_URL": None},
    {"PUBLIC_BASE_URL": "http://bank.example.com"},
    {"WEBAUTHN_ORIGIN": "http://bank.example.com"},
    {"KEK_SECRET": "s" * 48},
    {"CORS_ALLOWED_ORIGINS": ["*"]},
])
def test_unsafe_production_configuration_fails_closed(override):
    with pytest.raises(RuntimeError, match="Unsafe production configuration"):
        _validate_production_config(_production_config(**override))
