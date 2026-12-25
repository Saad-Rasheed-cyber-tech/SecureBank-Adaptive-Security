import hashlib
import hmac
import re
import secrets
import time
from collections import defaultdict, deque
from datetime import timedelta
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import current_app, g, request

from .audit import audit
from .errors import AccountHeld, AuthError, Forbidden, RateLimited, ValidationError
from .extensions import db
from .models import Session, TrustedDeviceRecord, User, utcnow

_ph = PasswordHasher()
_DUMMY_HASH = _ph.hash("dummy-password-for-timing")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
PHONE_RE = re.compile(r"^\+?[0-9]{10,15}$")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def check_password(stored_hash, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip() -> str:
    # X-Forwarded-For can be faked by any client. Behind a real proxy, set TRUSTED_PROXY_COUNT.
    return (request.remote_addr or "unknown")[:45]


def user_agent_summary() -> str:
    ua = (request.headers.get("User-Agent") or "Web Browser").strip()
    return ua[:255]


def device_label_from_ua(ua: str) -> str:
    u = (ua or "").lower()
    browser = "Browser"
    if "edg/" in u:
        browser = "Microsoft Edge"
    elif "chrome/" in u:
        browser = "Google Chrome"
    elif "firefox/" in u:
        browser = "Mozilla Firefox"
    elif "safari/" in u:
        browser = "Safari"
    elif "python-requests" in u:
        browser = "Device Client"
    os_name = "Desktop"
    if "windows" in u:
        os_name = "Windows"
    elif "mac os" in u or "macintosh" in u:
        os_name = "macOS"
    elif "android" in u:
        os_name = "Android"
    elif "iphone" in u or "ipad" in u:
        os_name = "iOS"
    elif "linux" in u:
        os_name = "Linux"
    return f"{browser} on {os_name}"[:120]


def device_fingerprint() -> str:
    ua = user_agent_summary()
    lang = request.headers.get("Accept-Language", "")[:64]
    client_hint = request.headers.get("X-Device-Id", "")[:64]
    raw = f"{ua}|{lang}|{client_hint}".encode()
    return hashlib.sha256(raw).hexdigest()


def issue_session_bundle(user, scope="full", minutes=None, is_remembered=False) -> dict:
    if scope == "full":
        from . import sim_guard
        sim_guard.on_new_session(user)
    token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    minutes = minutes or current_app.config["SESSION_MINUTES"]
    ua = user_agent_summary()
    sess = Session(
        user_id=user.id,
        token_hash=hash_token(token),
        csrf_token_hash=hash_token(csrf_token),
        scope=scope,
        device_label=device_label_from_ua(ua),
        ip_address=client_ip(),
        user_agent=ua,
        device_fingerprint=device_fingerprint(),
        is_remembered=is_remembered,
        expires_at=utcnow() + timedelta(minutes=minutes),
    )
    db.session.add(sess)
    return {"token": token, "csrf_token": csrf_token, "session": sess}


def issue_session(user, scope="full", minutes=None) -> str:
    return issue_session_bundle(user, scope=scope, minutes=minutes)["token"]


def register_trusted_device(user, *, approved=True) -> str:
    raw_token = secrets.token_urlsafe(32)
    ua = user_agent_summary()
    days = current_app.config.get("TRUSTED_DEVICE_DAYS", 30)
    rec = TrustedDeviceRecord(
        user_id=user.id,
        device_token_hash=hash_token(raw_token),
        device_fingerprint=device_fingerprint(),
        label=device_label_from_ua(ua),
        ip_address=client_ip(),
        user_agent=ua,
        trusted_until=utcnow() + timedelta(days=days),
        approved=approved,
    )
    db.session.add(rec)
    return raw_token


def is_trusted_device(user, raw_device_token: str | None) -> bool:
    # Trust is proven by the random, HttpOnly device token only. User-agent/IP
    # fingerprints are useful risk signals but are not secrets and must never
    # independently grant trusted-device status.
    if not raw_device_token:
        return False
    rec = (TrustedDeviceRecord.query.filter_by(user_id=user.id, device_token_hash=hash_token(raw_device_token), revoked=False, approved=True)
           .filter(TrustedDeviceRecord.trusted_until > utcnow()).first())
    if not rec:
        return False
    rec.last_used_at = utcnow()
    rec.ip_address = client_ip()
    return True


def is_known_device_fingerprint(user) -> bool:
    from .models import LoginActivity
    fp = device_fingerprint()
    prior = LoginActivity.query.filter_by(user_id=user.id, device_fingerprint=fp).filter(
        LoginActivity.outcome.in_(["SUCCESS", "PASSKEY_SUCCESS"])
    ).first()
    return prior is not None


# --- simple in-process rate limiter (single process only; Redis recommended for multi-worker production)
_hits = defaultdict(deque)


def rate_limit(key: str, limit: int, window_seconds: int):
    """Shared fixed-window limiter in production; local in-memory limiter for tests/dev only."""
    redis_url = current_app.config.get("REDIS_URL")
    if redis_url:
        try:
            import redis
            client = redis.Redis.from_url(redis_url, socket_connect_timeout=2, socket_timeout=2,
                                          health_check_interval=30)
            # Lua keeps increment + initial expiry atomic across workers/instances.
            count = client.eval(
                "local n=redis.call('INCR',KEYS[1]); "
                "if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return n",
                1, "securebank:rl:" + hashlib.sha256(key.encode()).hexdigest(), window_seconds,
            )
        except Exception:
            current_app.logger.exception("Shared rate-limit service unavailable")
            if current_app.config.get("ENV") == "production":
                raise RateLimited("security service temporarily unavailable; try again later")
            count = None
        if count is not None:
            if int(count) > limit:
                raise RateLimited("too many requests, try again later")
            return
    elif current_app.config.get("ENV") == "production":
        # Never silently fall back to per-process limits in a multi-worker deployment.
        raise RateLimited("shared security service is not configured")

    now = time.monotonic()
    q = _hits[key]
    while q and now - q[0] > window_seconds:
        q.popleft()
    if len(q) >= limit:
        raise RateLimited("too many requests, try again later")
    q.append(now)


def require_auth(*roles, scope="full", allow_restricted=True):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            cookie_tok = request.cookies.get(current_app.config["SESSION_COOKIE_NAME"])
            used_cookie = False
            raw_token = None
            if header.startswith("Bearer "):
                raw_token = header[7:].strip()
            elif cookie_tok:
                raw_token = cookie_tok.strip()
                used_cookie = True
            else:
                raise AuthError("missing credentials")

            sess = Session.query.filter_by(token_hash=hash_token(raw_token)).first()
            if not sess or sess.revoked or sess.expires_at < utcnow():
                raise AuthError("invalid or expired session")
            if sess.scope != scope:
                raise AuthError("invalid or expired session")

            if used_cookie and request.method in ("POST", "PUT", "PATCH", "DELETE"):
                csrf_hdr = request.headers.get("X-CSRF-Token", "")
                if not csrf_hdr or not sess.csrf_token_hash or not hmac.compare_digest(
                    hash_token(csrf_hdr), sess.csrf_token_hash
                ):
                    raise Forbidden("CSRF verification failed", "csrf_invalid")

            if sess.user_agent and sess.user_agent != user_agent_summary():
                sess.revoked = True
                audit("session.browser_mismatch", sess.user_id)
                db.session.commit()
                raise AuthError("invalid or expired session")

            user = db.session.get(User, sess.user_id)
            if not user or not user.is_active:
                raise AuthError("invalid or expired session")
            if scope == "full" and user.status == "HELD":
                raise AccountHeld("account is on hold; verify with your passkey or contact customer support")
            if scope == "full" and not allow_restricted and user.status == "RESTRICTED":
                raise Forbidden("account is temporarily restricted; submit an appeal or contact support", "account_restricted")
            # Once an account has an approved trusted device, every state-changing API
            # operation from another device is denied until that device is approved.
            # Read-only access remains available so the user can see the pending state.
            if scope == "full":
                trusted_count = TrustedDeviceRecord.query.filter_by(user_id=user.id, revoked=False, approved=True).filter(
                    TrustedDeviceRecord.trusted_until > utcnow()
                ).count()
                is_trusted = is_trusted_device(
                    user, request.cookies.get(current_app.config["TRUSTED_DEVICE_COOKIE_NAME"])
                )
                if trusted_count and not is_trusted and request.method in ("POST", "PUT", "PATCH", "DELETE"):
                    raise Forbidden(
                        "This device is pending approval. An existing trusted device must approve it before you can change settings or perform banking actions.",
                        "device_approval_required",
                    )
                if trusted_count and not is_trusted and not allow_restricted:
                    raise Forbidden(
                        "This device is not approved yet. Ask an existing trusted device to approve it.",
                        "device_approval_required",
                    )
            if roles and user.role not in roles:
                audit("access.denied", user.id, path=request.path)
                db.session.commit()
                raise Forbidden("insufficient privileges")

            from . import sim_guard
            sim_guard.enforce_request(user)

            sess.last_seen_at = utcnow()
            g.user, g.session = user, sess
            return fn(*args, **kwargs)
        return wrapper
    return deco


def validate_username(username):
    if not isinstance(username, str):
        raise ValidationError("username is required", "invalid_username")
    u = username.strip().lower()
    if not USERNAME_RE.match(u):
        raise ValidationError(
            "username must be 3 to 32 characters (letters, numbers, dot, underscore, hyphen)",
            "invalid_username",
        )
    return u


COMMON_PASSWORDS = frozenset({
    "password1234", "123456789012", "qwertyuiop12", "passwordpassword",
    "iloveyou1234", "admin1234567", "welcome12345", "1q2w3e4r5t6y",
})


def validate_password(pw):
    if not isinstance(pw, str) or not (12 <= len(pw) <= 128):
        raise ValidationError("password must be 12 to 128 characters", "weak_password")
    # A short local sample of leaked passwords. A real bank would check a full breach database.
    if pw.lower() in COMMON_PASSWORDS:
        raise ValidationError("this password appears in data breaches; choose another", "weak_password")
