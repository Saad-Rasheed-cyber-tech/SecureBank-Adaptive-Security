import os

import click
from sqlalchemy import text
from flask import Flask, request, send_from_directory
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import Config
from .errors import register_errors
from .extensions import db

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "static")

def _validate_production_config(cfg):
    """Fail closed on development defaults that are unsafe on a public banking service."""
    if str(cfg.get("ENV", "")).lower() != "production":
        return
    errors = []
    secret = cfg.get("SECRET_KEY") or ""
    kek = cfg.get("KEK_SECRET") or ""
    if len(secret) < 32:
        errors.append("SECRET_KEY must contain at least 32 characters")
    if len(kek) < 32 or kek == secret:
        errors.append("KEK_SECRET must be a separate secret of at least 32 characters")
    if not cfg.get("COOKIE_SECURE"):
        errors.append("COOKIE_SECURE must be true (HTTPS only)")
    delivery = cfg.get("OTP_DELIVERY")
    if delivery not in ("smtp", "sms"):
        errors.append("OTP_DELIVERY must use a real smtp or sms provider in production")
    elif delivery == "smtp" and not (cfg.get("SMTP_HOST") and (cfg.get("SMTP_FROM") or cfg.get("SMTP_USER"))):
        errors.append("SMTP_HOST and SMTP_FROM (or SMTP_USER) are required for production email OTP")
    elif delivery == "sms" and not (str(cfg.get("SMS_WEBHOOK_URL", "")).startswith("https://") and cfg.get("SMS_API_KEY")):
        errors.append("SMS requires an HTTPS webhook and SMS_API_KEY in production")
    if cfg.get("ALLOW_TEST_DEPOSITS"):
        errors.append("ALLOW_TEST_DEPOSITS must be false in production")
    if cfg.get("ALLOW_HEURISTIC_SCAN_FALLBACK"):
        errors.append("ALLOW_HEURISTIC_SCAN_FALLBACK must be false in production")
    if not cfg.get("REDIS_URL"):
        errors.append("REDIS_URL is required for shared rate limiting in production")
    if not str(cfg.get("PUBLIC_BASE_URL", "")).startswith("https://"):
        errors.append("PUBLIC_BASE_URL must use HTTPS")
    if not str(cfg.get("WEBAUTHN_ORIGIN", "")).startswith("https://"):
        errors.append("WEBAUTHN_ORIGIN must use HTTPS")
    origins = cfg.get("CORS_ALLOWED_ORIGINS", [])
    if any("*" in origin for origin in origins):
        errors.append("CORS_ALLOWED_ORIGINS must not contain wildcard origins")
    if errors:
        raise RuntimeError("Unsafe production configuration: " + "; ".join(errors))


def create_app(config_object=Config):
    app = Flask(__name__, static_folder=None)
    app.config.from_object(config_object)
    _validate_production_config(app.config)
    if not app.config.get("TESTING") and not app.config.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY is not set. Check your .env file.")
    if not app.config.get("SQLALCHEMY_DATABASE_URI"):
        raise RuntimeError("DATABASE_URL is not set. Check your .env file.")

    proxies = app.config.get("TRUSTED_PROXY_COUNT", 0)
    if proxies > 0:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies)

    db.init_app(app)
    from . import models  # noqa: F401
    from .api import bp
    app.register_blueprint(bp)
    register_errors(app)

    @app.before_request
    def handle_cors_preflight():
        if request.method == "OPTIONS" and request.path.startswith("/api/"):
            origin = request.headers.get("Origin")
            if origin and origin in app.config.get("CORS_ALLOWED_ORIGINS", []):
                resp = app.make_response(("", 204))
                resp.headers["Access-Control-Allow-Origin"] = origin
                resp.headers["Access-Control-Allow-Credentials"] = "true"
                resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-CSRF-Token, X-Device-Id"
                resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
                resp.headers["Vary"] = "Origin"
                return resp

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        local_signer = " http://127.0.0.1:8765 http://localhost:8765" if app.config.get("ENV") != "production" else ""
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'self'; object-src 'none'; "
            "form-action 'self'; frame-ancestors 'none'; "
            "script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'" + local_signer
        )
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if app.config.get("COOKIE_SECURE"):
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        origin = request.headers.get("Origin")
        if origin and origin in app.config.get("CORS_ALLOWED_ORIGINS", []):
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
            resp.headers["Vary"] = "Origin"
        if resp.mimetype == "application/json":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/")
    def index():
        return send_from_directory(STATIC_DIR, "index.html", max_age=0)

    @app.get("/static/<path:name>")
    def static_files(name):
        return send_from_directory(STATIC_DIR, name, max_age=0)

    if not app.config.get("TESTING") and app.config["OTP_DELIVERY"] == "dev_inbox":
        app.logger.warning(
            "OTP_DELIVERY=dev_inbox: verification codes are simulated in memory for development only. "
            "Set OTP_DELIVERY=smtp or sms for real delivery."
        )

    with app.app_context():
        db.create_all()
        # Backward-compatible migration for the trusted-device approval workflow.
        try:
            if db.engine.dialect.name == "sqlite":
                columns = {row[1] for row in db.session.execute(text("PRAGMA table_info(trusted_devices)")).all()}
                if columns and "approved" not in columns:
                    db.session.execute(text("ALTER TABLE trusted_devices ADD COLUMN approved BOOLEAN NOT NULL DEFAULT 1"))
            elif db.engine.dialect.name == "postgresql":
                db.session.execute(text(
                    "ALTER TABLE trusted_devices ADD COLUMN IF NOT EXISTS approved BOOLEAN NOT NULL DEFAULT TRUE"
                ))
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise
        email = app.config.get("DEV_ADMIN_EMAIL")
        pw = app.config.get("DEV_ADMIN_PASSWORD")
        uname = (app.config.get("DEV_ADMIN_USERNAME") or "admin").lower()
        if not app.config.get("TESTING") and email and pw:
            from .models import User
            from .security import hash_password, validate_password
            if not User.query.filter((User.username == uname) | (User.email == email.lower())).first():
                validate_password(pw)
                db.session.add(User(
                    username=uname,
                    email=email.lower(),
                    full_name="Bank Administrator",
                    role="admin",
                    password_hash=hash_password(pw),
                ))
                db.session.commit()

    @app.cli.command("create-admin")
    @click.argument("email")
    @click.option("--username", default="admin")
    @click.option("--name", default="Bank Administrator")
    @click.option("--role", default="admin", type=click.Choice(["admin", "fraud_analyst", "security_analyst", "support"]))
    @click.password_option()
    def create_admin(email, username, name, role, password):
        """Create a privileged bank staff or administrator account."""
        from .models import User
        from .security import hash_password, validate_password, validate_username
        uname = validate_username(username)
        validate_password(password)
        db.session.add(User(
            username=uname,
            email=email.lower(),
            full_name=name,
            role=role,
            password_hash=hash_password(password),
        ))
        db.session.commit()
        click.echo(f"{role} created ({uname})")

    from .sim_guard import bp as sim_bp
    app.register_blueprint(sim_bp)

    @app.cli.command("sim-check")
    @click.argument("username")
    @click.argument("iccid")
    def sim_check(username, iccid):
        """DEMO: report the SIM number the telco sees. A changed number means a swap."""
        from .models import User
        from .sim_guard import record_sim
        user = User.query.filter_by(username=username.lower()).first()
        if not user:
            raise click.ClickException("user not found")
        link = record_sim(user, iccid)
        click.echo(f"SIM SWAP detected. Freeze link: {link}" if link else "SIM recorded.")

    @app.cli.command("reset-mfa")
    @click.argument("username")
    def reset_mfa(username):
        """Staff recovery for a lost passkey device. Check the customer's identity first."""
        from .audit import audit
        from .models import Session, User
        user = User.query.filter_by(username=username.lower()).first()
        if not user:
            raise click.ClickException("user not found")
        user.preferred_mfa = "otp"
        Session.query.filter_by(user_id=user.id).update({"revoked": True})
        audit("auth.mfa_reset_by_staff", user.id)
        db.session.commit()
        click.echo("MFA set to one-time code; sessions signed out.")

    return app
