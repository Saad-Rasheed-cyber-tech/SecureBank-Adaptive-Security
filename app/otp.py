"""One-time codes: short-lived (default 15s), single-use, stored only as an HMAC, bound to a purpose.

Three consecutive wrong codes put the account on HOLD and revoke its sessions.
Delivery: "smtp" sends email, "sms" posts to SMS_WEBHOOK_URL, "dev_inbox" keeps the code in
process memory for development simulation only and is disabled in production.
"""
import hashlib
import hmac
import secrets
import smtplib
import time
import uuid
from datetime import timedelta
from email.message import EmailMessage

import requests
from flask import current_app

from .audit import audit
from .errors import AccountHeld, AuthError, BankError
from .extensions import db
from .models import OtpChallenge, Session, User, utcnow
from .notifications import alert, notify
from .security import rate_limit

_DEV_OUTBOX = {}  # challenge_id -> (code, expires_at_monotonic). Memory only, never persisted or logged.


def _hash(code: str, challenge_id: str) -> str:
    key = (current_app.config.get("SECRET_KEY") or "").encode()
    return hmac.new(key, f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()


def _send_email(user, code, ttl):
    cfg = current_app.config
    if not cfg.get("SMTP_HOST"):
        raise BankError("email delivery is not configured", "otp_delivery_unavailable", 503)
    msg = EmailMessage()
    msg["Subject"] = "Your Secure Bank verification code"
    msg["From"] = cfg.get("SMTP_FROM") or cfg.get("SMTP_USER")
    msg["To"] = user.email
    msg.set_content(
        f"Your one-time verification code is {code}. It expires in {ttl} seconds and can only be used once. "
        "Secure Bank staff will never ask you for this code."
    )
    try:
        with smtplib.SMTP(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=10) as smtp:
            smtp.starttls()
            if cfg.get("SMTP_USER"):
                smtp.login(cfg["SMTP_USER"], cfg["SMTP_PASSWORD"] or "")
            smtp.send_message(msg)
    except Exception:
        raise BankError("the verification code could not be sent", "otp_delivery_failed", 503)


def _send_sms(user, code, ttl):
    cfg = current_app.config
    if not cfg.get("SMS_WEBHOOK_URL") or not user.phone:
        raise BankError("SMS delivery is not configured or phone number is missing", "otp_delivery_unavailable", 503)
    headers = {"Authorization": f"Bearer {cfg['SMS_API_KEY']}"} if cfg.get("SMS_API_KEY") else {}
    try:
        r = requests.post(
            cfg["SMS_WEBHOOK_URL"],
            json={"to": user.phone, "message": f"Secure Bank code: {code}. Valid {ttl}s. Do not share."},
            headers=headers,
            timeout=6,
        )
        if r.status_code >= 400:
            raise RuntimeError("sms provider error")
    except Exception:
        raise BankError("SMS verification code could not be sent", "otp_delivery_failed", 503)


def _deliver(user, challenge_id, code, ttl):
    mode = current_app.config["OTP_DELIVERY"]
    if mode == "dev_inbox":
        now = time.monotonic()
        for k in [k for k, (_, exp) in _DEV_OUTBOX.items() if exp < now]:
            del _DEV_OUTBOX[k]
        _DEV_OUTBOX[challenge_id] = (code, now + ttl)
    elif mode == "smtp":
        _send_email(user, code, ttl)
    elif mode == "sms":
        _send_sms(user, code, ttl)
    else:
        raise BankError("OTP delivery is not configured", "otp_delivery_unavailable", 503)


def dev_peek(challenge_id):
    """Development inbox only. Returns None when the code has expired or never existed."""
    item = _DEV_OUTBOX.get(challenge_id)
    if not item or item[1] < time.monotonic():
        return None
    return {"code": item[0], "seconds_left": round(item[1] - time.monotonic(), 1)}


def issue(user, purpose, tx_id=None):
    from . import sim_guard
    sim_guard.check_otp(user, purpose)
    rate_limit(f"otp:{user.id}", 10, 60)
    cooldown = current_app.config.get("OTP_RESEND_COOLDOWN_SECONDS", 0)
    if cooldown > 0:
        recent = (OtpChallenge.query.filter_by(user_id=user.id, purpose=purpose, tx_id=tx_id)
                  .order_by(OtpChallenge.created_at.desc()).first())
        if recent and (utcnow() - recent.created_at).total_seconds() < cooldown and not recent.consumed:
            # Allow issuing if the previous challenge has already expired
            if utcnow() <= recent.expires_at:
                rate_limit(f"otp_cd:{user.id}:{purpose}", 1, cooldown)

    ttl = current_app.config["OTP_TTL_SECONDS"]
    # Every new OTP invalidates any previous unused OTP for the same user/purpose/transaction
    OtpChallenge.query.filter_by(user_id=user.id, purpose=purpose, tx_id=tx_id, consumed=False).update({"consumed": True})
    cid = str(uuid.uuid4())
    code = f"{secrets.randbelow(1_000_000):06d}"
    db.session.add(OtpChallenge(
        id=cid, user_id=user.id, purpose=purpose, tx_id=tx_id,
        code_hash=_hash(code, cid), expires_at=utcnow() + timedelta(seconds=ttl),
    ))
    db.session.flush()
    try:
        _deliver(user, cid, code, ttl)
    except BankError:
        db.session.rollback()
        raise
    audit("otp.issued", user.id, purpose=purpose, challenge_id=cid, channel=current_app.config["OTP_DELIVERY"])
    db.session.commit()
    return {
        "challenge_id": cid,
        "expires_in_seconds": ttl,
        "channel": current_app.config["OTP_DELIVERY"],
        "dev_mode": current_app.config["OTP_DELIVERY"] == "dev_inbox",
    }


def hold_account(user, reason):
    user.status, user.hold_reason, user.hold_since = "HELD", reason, utcnow()
    Session.query.filter_by(user_id=user.id).update({"revoked": True})
    audit("account.held", user.id, reason=reason)
    alert(user, "account_hold", "CRITICAL", "Security Hold Activated",
          "Your account was placed on temporary security hold after repeated failed verification attempts.")
    notify(user, "security", "Account Security Hold",
           "Your account has been placed on a temporary security hold. Verify with your passkey or contact support.",
           send_email=True)
    db.session.commit()


def verify(challenge_id, code, purpose, tx_id=None, user=None):
    """Checks a code. Consumes it on success. Returns the User. Raises AuthError / AccountHeld otherwise."""
    cfg = current_app.config
    if not isinstance(challenge_id, str):
        raise AuthError("verification code is not valid", "otp_invalid")
    ch = (OtpChallenge.query.filter_by(id=challenge_id, purpose=purpose)
          .populate_existing().with_for_update().first())
    if (ch is None or (user is not None and ch.user_id != user.id)
            or (tx_id is not None and ch.tx_id != tx_id)):
        raise AuthError("verification code is not valid", "otp_invalid")
    owner = db.session.get(User, ch.user_id)
    if owner.status == "HELD":
        raise AccountHeld("account is on hold")
    from . import sim_guard
    sim_guard.check_otp(owner, purpose)
    if ch.consumed:
        raise AuthError("verification code is no longer valid", "otp_invalid")
    if utcnow() > ch.expires_at:
        ch.consumed = True
        audit("otp.expired", owner.id, challenge_id=ch.id)
        db.session.commit()
        raise AuthError("the verification code has expired; please request a new code", "otp_expired")

    well_formed = isinstance(code, str) and len(code) == 6 and code.isdigit()
    if not (well_formed and hmac.compare_digest(_hash(code, ch.id), ch.code_hash)):
        ch.attempts += 1
        if purpose == "password_reset":
            # Anyone can request a reset, so wrong codes cancel the code but never hold the account.
            ch.consumed = ch.attempts >= cfg["OTP_MAX_FAILURES"]
            audit("otp.failed", owner.id, challenge_id=ch.id, failures=ch.attempts)
            db.session.commit()
            raise AuthError("verification code is not valid", "otp_invalid")
        owner.otp_failures += 1
        if owner.otp_failures >= cfg["OTP_MAX_FAILURES"]:
            ch.consumed = True
            hold_account(owner, "otp_failed_3_times")
            raise AccountHeld("3 incorrect verification codes: your account is temporarily on hold. Unlock using your passkey or contact support.")
        left = cfg["OTP_MAX_FAILURES"] - owner.otp_failures
        audit("otp.failed", owner.id, challenge_id=ch.id, failures=owner.otp_failures)
        db.session.commit()
        raise AuthError(f"incorrect code; {left} attempt(s) remaining before security hold", "otp_incorrect")

    ch.consumed = True
    owner.otp_failures = 0
    audit("otp.verified", owner.id, purpose=purpose, challenge_id=ch.id)
    db.session.commit()
    return owner
