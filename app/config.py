import os

from dotenv import load_dotenv

load_dotenv()

_BASE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.abspath(os.path.join(_BASE, ".."))


class Config:
    ENV = os.environ.get("APP_ENV", "development")
    # No DATABASE_URL -> a local SQLite file (easy to run). Set DATABASE_URL to a PostgreSQL URL for concurrent use.
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or "sqlite:///" + os.path.join(_ROOT, "quantumshield.db").replace("\\", "/")
    DEV_ADMIN_USERNAME = os.environ.get("DEV_ADMIN_USERNAME", "admin")
    DEV_ADMIN_EMAIL = os.environ.get("DEV_ADMIN_EMAIL")
    DEV_ADMIN_PASSWORD = os.environ.get("DEV_ADMIN_PASSWORD")
    SECRET_KEY = os.environ.get("SECRET_KEY")
    KEK_SECRET = os.environ.get("KEK_SECRET")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024  # 2 MB request limit (QR images)
    COOLING_HOURS = 48
    SIM_SWAP_WINDOW_HOURS = 48
    COOLING_CAP_MINOR = 500_000  # PKR 5,000 aggregate cap during the 48-hour cooling period
    PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "http://localhost:5000")
    TRUSTED_PROXY_COUNT = int(os.environ.get("TRUSTED_PROXY_COUNT", "0"))
    REDIS_URL = os.environ.get("REDIS_URL")
    SESSION_MINUTES = int(os.environ.get("SESSION_MINUTES", "30"))
    TRANSFER_TTL_SECONDS = 300
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 15
    ALLOW_TEST_DEPOSITS = os.environ.get("ALLOW_TEST_DEPOSITS", "false").lower() == "true"
    MODEL_DIR = os.environ.get("MODEL_DIR", os.path.join(_BASE, "..", "ml", "artifacts"))
    # Exact HTTPS host allowlist. The .test entry is a development-only fixture;
    # production defaults to an empty list and must be configured explicitly.
    _demo_allowlist = "secure-bank.test" if os.environ.get("APP_ENV", "development").lower() != "production" else ""
    TRUSTED_URL_DOMAINS = [d.strip().lower() for d in os.environ.get("TRUSTED_URL_DOMAINS", _demo_allowlist).split(",") if d.strip()]
    ALLOW_HEURISTIC_SCAN_FALLBACK = os.environ.get("ALLOW_HEURISTIC_SCAN_FALLBACK", "true").lower() == "true"
    # --- one-time codes (OTP) and multi-factor login
    OTP_TTL_SECONDS = int(os.environ.get("OTP_TTL_SECONDS", "15"))
    OTP_MAX_FAILURES = 3
    OTP_RESEND_COOLDOWN_SECONDS = int(os.environ.get("OTP_RESEND_COOLDOWN_SECONDS", "5"))
    OTP_DELIVERY = os.environ.get("OTP_DELIVERY", "dev_inbox")  # "dev_inbox" (DEV ONLY), "smtp", or "sms"
    MFA_ON_LOGIN = os.environ.get("MFA_ON_LOGIN", "true").lower() == "true"
    REQUIRE_TRANSFER_OTP = True
    PREAUTH_MINUTES = 5
    REQUIRE_CLIENT_SIGNATURE = True  # every transfer is signed by the browser (or a registered device)
    HIGH_VALUE_THRESHOLD_MINOR = int(os.environ.get("HIGH_VALUE_THRESHOLD_MINOR", "5000000"))  # PKR 50,000.00
    # --- cookies & CORS
    SESSION_COOKIE_NAME = "qs_session"
    CSRF_COOKIE_NAME = "qs_csrf"
    TRUSTED_DEVICE_COOKIE_NAME = "qs_device"
    TRUSTED_DEVICE_DAYS = 30
    COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"
    CORS_ALLOWED_ORIGINS = [
        o.strip() for o in os.environ.get("CORS_ALLOWED_ORIGINS", "http://localhost:5000,http://127.0.0.1:5000").split(",")
        if o.strip()
    ]
    # --- delivery providers (SMTP / SMS webhook)
    SMTP_HOST = os.environ.get("SMTP_HOST")
    SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
    SMTP_USER = os.environ.get("SMTP_USER")
    SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD")
    SMTP_FROM = os.environ.get("SMTP_FROM")
    SMS_WEBHOOK_URL = os.environ.get("SMS_WEBHOOK_URL")
    SMS_API_KEY = os.environ.get("SMS_API_KEY")
    # --- WebAuthn (Windows Hello / Touch ID / Face ID)
    WEBAUTHN_RP_ID = os.environ.get("WEBAUTHN_RP_ID", "localhost")
    WEBAUTHN_RP_NAME = "Secure Bank"
    WEBAUTHN_ORIGIN = os.environ.get("WEBAUTHN_ORIGIN", "http://localhost:5000")
    PHISHING_THRESHOLD = 0.75
    SUSPICIOUS_THRESHOLD = 0.45


class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SECRET_KEY = "test-only"
    KEK_SECRET = "test-only-kek-material"
    ALLOW_TEST_DEPOSITS = True
    MFA_ON_LOGIN = False
    REQUIRE_CLIENT_SIGNATURE = False  # enabled explicitly by the signing tests
    OTP_DELIVERY = "dev_inbox"
    OTP_RESEND_COOLDOWN_SECONDS = 0
    ALLOW_HEURISTIC_SCAN_FALLBACK = False
