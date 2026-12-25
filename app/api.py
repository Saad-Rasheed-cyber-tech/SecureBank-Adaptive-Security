import base64
import binascii
import csv
import io
import json
import uuid
from datetime import datetime, timedelta

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import load_der_public_key
from flask import Blueprint, Response, current_app, g, jsonify, make_response, request
from sqlalchemy import text

from . import fraud, kms, ledger, otp, phishing, pqc, receipts, sim_guard, webauthn_service
from .audit import audit, verify_chain
from .errors import AccountHeld, AuthError, BankError, Conflict, Forbidden, NotFound, ValidationError
from .extensions import db
from .models import (
    SessionKey,
    Account,
    AuditLog,
    Beneficiary,
    Card,
    CryptoKey,
    Device,
    FraudAssessment,
    FraudCase,
    LedgerEntry,
    LoginActivity,
    Notification,
    SecurityAlert,
    Session,
    SupportTicket,
    Transaction,
    TrustedDeviceRecord,
    User,
    WebAuthnCredential,
    utcnow,
)
from .notifications import alert, notify
from .security import (
    EMAIL_RE,
    PHONE_RE,
    _DUMMY_HASH,
    check_password,
    client_ip,
    device_fingerprint,
    hash_password,
    is_trusted_device,
    issue_session_bundle,
    rate_limit,
    register_trusted_device,
    require_auth,
    user_agent_summary,
    validate_password,
    validate_username,
)

bp = Blueprint("api", __name__, url_prefix="/api/v1")

STAFF_ROLES = ("admin", "fraud_analyst", "security_analyst", "support")


def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValidationError("a JSON object body is required")
    return data


def need_str(data, key, max_len=200):
    v = data.get(key)
    if not isinstance(v, str) or not v.strip() or len(v) > max_len:
        raise ValidationError(f"'{key}' is required (text, up to {max_len} characters)")
    return v.strip()


def b64(value, label, exact_len=None):
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, TypeError, ValueError):
        raise ValidationError(f"'{label}' must be valid base64")
    if exact_len and len(raw) != exact_len:
        raise ValidationError(f"'{label}' has the wrong length")
    return raw


def tx_dict(tx):
    return {
        "id": tx.id,
        "reference": tx.reference or tx.id[:12].upper(),
        "kind": tx.kind,
        "status": tx.status,
        "from_account": tx.from_account.account_number,
        "from_account_masked": ledger.mask_account(tx.from_account.account_number),
        "to_account": tx.to_account.account_number,
        "to_account_masked": ledger.mask_account(tx.to_account.account_number),
        "amount": ledger.fmt_minor(tx.amount_minor),
        "fee": ledger.fmt_minor(tx.fee_minor or 0),
        "currency": tx.currency,
        "note": tx.note,
        "risk_score": tx.risk_score,
        "risk_decision": tx.risk_decision,
        "failure_reason": tx.failure_reason,
        "created_at": tx.created_at.isoformat(),
        "completed_at": tx.completed_at.isoformat() if tx.completed_at else None,
        "reverses_tx_id": tx.reverses_tx_id,
    }


def acct_dict(a):
    avail = ledger.available_balance_minor(a)
    return {
        "id": a.id,
        "account_number": a.account_number,
        "masked_number": ledger.mask_account(a.account_number),
        "iban": a.iban,
        "account_type": a.account_type,
        "currency": a.currency,
        "balance": ledger.fmt_minor(a.balance_minor),
        "available_balance": ledger.fmt_minor(avail),
        "held_balance": ledger.fmt_minor(a.held_minor or 0),
        "status": a.status,
    }


def card_dict(c: Card):
    return {
        "id": c.id,
        "account_id": c.account_id,
        "card_label": c.card_label,
        "network": c.network,
        "card_type": c.card_type,
        "masked_pan": c.masked_pan,
        "last4": c.last4,
        "expiry": f"{c.expiry_month:02d}/{str(c.expiry_year)[-2:]}",
        "status": c.status,
        "daily_limit": ledger.fmt_minor(c.daily_limit_minor),
        "online_enabled": c.online_enabled,
        "international_enabled": c.international_enabled,
        "contactless_enabled": c.contactless_enabled,
    }


def page_args():
    try:
        page = max(int(request.args.get("page", 1)), 1)
        per = min(max(int(request.args.get("per_page", 20)), 1), 100)
    except ValueError:
        raise ValidationError("page and per_page must be integers")
    return page, per


def _attach_session_cookies(resp, bundle: dict, trusted_device_token: str | None = None):
    cfg = current_app.config
    secure = cfg.get("COOKIE_SECURE", False)
    max_age = cfg["SESSION_MINUTES"] * 60
    resp.set_cookie(
        cfg["SESSION_COOKIE_NAME"], bundle["token"],
        max_age=max_age, httponly=True, samesite="Lax", secure=secure,
    )
    resp.set_cookie(
        cfg["CSRF_COOKIE_NAME"], bundle["csrf_token"],
        max_age=max_age, httponly=False, samesite="Lax", secure=secure,
    )
    if trusted_device_token:
        resp.set_cookie(
            cfg["TRUSTED_DEVICE_COOKIE_NAME"], trusted_device_token,
            max_age=cfg.get("TRUSTED_DEVICE_DAYS", 30) * 86400,
            httponly=True, samesite="Lax", secure=secure,
        )
    return resp


def _log_login(user_id, username_attempted: str, outcome: str, is_new: bool = False, risk: str = "LOW"):
    db.session.add(LoginActivity(
        user_id=user_id,
        username_attempted=username_attempted[:64],
        ip_address=client_ip(),
        user_agent=user_agent_summary(),
        device_fingerprint=device_fingerprint(),
        is_new_device=is_new,
        risk_level=risk,
        outcome=outcome,
    ))


@bp.get("/health")
def health():
    db.session.execute(text("SELECT 1"))
    return jsonify({"status": "ok", "database": "ok"})


# ------------------------------------------------------------------ authentication
@bp.post("/auth/register")
def register():
    rate_limit(f"register:{client_ip()}", 12, 60)
    d = body()
    username = validate_username(d.get("username"))
    email = need_str(d, "email", 254).lower()
    name = need_str(d, "full_name", 100)
    phone = (d.get("phone") or "").strip() or None
    if not EMAIL_RE.match(email):
        raise ValidationError("email address is not valid")
    if phone and not PHONE_RE.match(phone):
        raise ValidationError("phone number must be 10 to 15 digits")
    validate_password(d.get("password"))
    if d["password"].lower() in (username, email):
        raise ValidationError("password cannot match your username or email", "weak_password")
    if User.query.filter((User.username == username) | (User.email == email)).first():
        raise ValidationError("username or email is already registered", "registration_failed")

    user = User(
        username=username,
        email=email,
        phone=phone,
        full_name=name,
        password_hash=hash_password(d["password"]),
    )
    db.session.add(user)
    db.session.flush()
    audit("auth.registered", user.id, username=username)
    notify(user, "security", "Welcome to Secure Bank",
           f"Your digital banking profile (@{username}) has been created.")
    db.session.commit()
    return jsonify({"id": user.id, "username": user.username, "email": user.email, "full_name": user.full_name}), 201


@bp.post("/auth/login")
def login():
    rate_limit(f"login:{client_ip()}", 25, 60)
    d = body()
    if "email" in d and "username" not in d:
        raise ValidationError("sign in using your username, not your email address", "username_required")
    username = validate_username(d.get("username"))
    password = d.get("password")
    remember_device = bool(d.get("remember_device", False))
    if not isinstance(password, str) or len(password) > 128:
        raise AuthError("invalid username or password, or account temporarily locked")

    user = User.query.filter_by(username=username).first()
    cfg = current_app.config
    if user is None:
        check_password(_DUMMY_HASH, password)
        _log_login(None, username, "FAILED_PASSWORD", risk="MEDIUM")
        db.session.commit()
        raise AuthError("invalid username or password, or account temporarily locked")
    if user.locked_until and user.locked_until > utcnow():
        _log_login(user.id, username, "LOCKED_OUT", risk="HIGH")
        audit("auth.login_blocked_locked", user.id)
        db.session.commit()
        raise AuthError("account is temporarily locked due to repeated failed attempts")
    if not user.is_active or not check_password(user.password_hash, password):
        user.failed_logins += 1
        if user.failed_logins >= cfg["MAX_FAILED_LOGINS"]:
            user.locked_until = utcnow() + timedelta(minutes=cfg["LOCKOUT_MINUTES"])
            user.failed_logins = 0
            audit("auth.locked_out", user.id)
            notify(user, "security", "Account Temporarily Locked",
                   "Multiple failed login attempts locked your sign-in temporarily.", send_email=True)
        _log_login(user.id, username, "FAILED_PASSWORD", risk="HIGH" if user.failed_logins >= 3 else "MEDIUM")
        audit("auth.login_failed", user.id)
        db.session.commit()
        raise AuthError("invalid username or password, or account temporarily locked")

    user.failed_logins, user.locked_until = 0, None

    if user.status == "HELD":
        bundle = issue_session_bundle(user, scope="unlock", minutes=cfg["PREAUTH_MINUTES"])
        _log_login(user.id, username, "HELD", risk="HIGH")
        audit("auth.login_while_held", user.id)
        db.session.commit()
        has_bio = WebAuthnCredential.query.filter_by(user_id=user.id).count() > 0
        resp = make_response(jsonify({
            "status": "held",
            "token": bundle["token"],
            "csrf_token": bundle["csrf_token"],
            "has_biometric": has_bio,
            "message": "Your account is on temporary security hold. Verify with your passkey or contact support.",
        }))
        return _attach_session_cookies(resp, bundle)

    raw_dev_cookie = request.cookies.get(cfg["TRUSTED_DEVICE_COOKIE_NAME"])
    known = is_trusted_device(user, raw_dev_cookie)
    has_prior_logins = LoginActivity.query.filter(
        LoginActivity.user_id == user.id,
        LoginActivity.outcome.in_(["SUCCESS", "PASSKEY_SUCCESS"]),
    ).count() > 0
    is_new_dev = has_prior_logins and not known

    if is_new_dev:
        alert(user, "new_device", "WARN", "Sign-in From Unrecognized Device",
              f"A sign-in attempt was made from a new device ({user_agent_summary()[:80]}).")
        notify(user, "security", "New Device Login Attempt",
               "We detected a login attempt from a new device or browser. Additional verification was required.",
               send_email=True)

    flagged = sim_guard.flagged(user)
    need_otp = (cfg["MFA_ON_LOGIN"] and user.mfa_enabled) or is_new_dev or flagged
    if need_otp:
        _log_login(user.id, username, "MFA_REQUIRED", is_new=is_new_dev, risk="MEDIUM" if is_new_dev else "LOW")
        db.session.commit()
        if (user.preferred_mfa == "passkey" or is_new_dev or flagged) and _has_passkey(user):
            return jsonify(_passkey_challenge(user))
        ch = otp.issue(user, "login")
        ch["status"] = "mfa_required"
        ch["new_device_detected"] = is_new_dev
        return jsonify(ch)

    trusted_tok = register_trusted_device(user) if remember_device else None
    bundle = issue_session_bundle(user, is_remembered=remember_device)
    _log_login(user.id, username, "SUCCESS", is_new=is_new_dev)
    audit("auth.login_ok", user.id)
    notify(user, "login", "Successful Sign-In", f"Signed in on {bundle['session'].device_label}.")
    db.session.commit()
    resp = make_response(jsonify({
        "status": "ok",
        "token": bundle["token"],
        "csrf_token": bundle["csrf_token"],
        "expires_in_minutes": cfg["SESSION_MINUTES"],
        "role": user.role,
    }))
    return _attach_session_cookies(resp, bundle, trusted_tok)


@bp.post("/auth/login/verify")
def login_verify():
    """Second login factor: verifies one-time code after password step."""
    rate_limit(f"loginv:{client_ip()}", 20, 60)
    d = body()
    remember_device = bool(d.get("remember_device", False))
    user = otp.verify(need_str(d, "challenge_id", 36), d.get("code"), "login")
    if user.preferred_mfa == "both" and _has_passkey(user):
        return jsonify(_passkey_challenge(user))
    return _finish_login(user, "otp", remember_device)


def _has_passkey(user) -> bool:
    return WebAuthnCredential.query.filter_by(user_id=user.id).count() > 0


def _passkey_challenge(user) -> dict:
    """Second sign-in step by passkey. Only reachable after the password was accepted."""
    options = webauthn_service.authentication_options(user, purpose="mfa")
    return {"status": "passkey_required", "options": options, "challenge_id": options["challenge_id"]}


def _finish_login(user, method: str, remember_device: bool):
    raw_cookie = request.cookies.get(current_app.config["TRUSTED_DEVICE_COOKIE_NAME"])
    already_trusted = is_trusted_device(user, raw_cookie)
    approved_devices = (TrustedDeviceRecord.query.filter_by(user_id=user.id, revoked=False, approved=True)
                        .filter(TrustedDeviceRecord.trusted_until > utcnow()).count())
    pending_device = bool(approved_devices and not already_trusted)
    # First device may enroll itself after MFA. Later devices are pending until an existing trusted device approves.
    trusted_tok = None
    if pending_device:
        trusted_tok = register_trusted_device(user, approved=False)
    elif remember_device and not already_trusted:
        trusted_tok = register_trusted_device(user, approved=True)
    bundle = issue_session_bundle(user, is_remembered=bool(already_trusted or (remember_device and not pending_device)))
    _log_login(user.id, user.username, "SUCCESS", is_new=False)
    audit("auth.login_ok", user.id, mfa=method)
    notify(user, "login", "Successful Sign-In", f"Verified sign-in on {bundle['session'].device_label}.")
    db.session.commit()
    resp = make_response(jsonify({
        "status": "ok",
        "token": bundle["token"],
        "csrf_token": bundle["csrf_token"],
        "expires_in_minutes": current_app.config["SESSION_MINUTES"],
        "role": user.role,
        "device_approval_required": pending_device,
        "message": ("Login verified. This device is waiting for approval from an existing trusted device." if pending_device else "Login successful."),
    }))
    return _attach_session_cookies(resp, bundle, trusted_tok)


@bp.post("/auth/passkey/second-factor")
def passkey_second_factor():
    rate_limit(f"pk2:{client_ip()}", 20, 60)
    d = body()
    cred = d.get("credential")
    if not isinstance(cred, dict):
        raise ValidationError("'credential' is required")
    user = webauthn_service.verify_assertion(cred, "mfa", challenge_id=need_str(d, "challenge_id", 36))
    if user.status == "HELD":
        raise Forbidden("account is on security hold; sign in again to unlock it", "account_held")
    return _finish_login(user, "passkey", bool(d.get("remember_device", False)))


@bp.post("/auth/passkey/options")
def passkey_login_options():
    rate_limit(f"pkopt:{client_ip()}", 20, 60)
    d = request.get_json(silent=True) or {}
    uname = d.get("username")
    if uname:
        uname = validate_username(uname)
    return jsonify(webauthn_service.login_options(uname))


@bp.post("/auth/passkey/verify")
def passkey_login_verify():
    rate_limit(f"pkver:{client_ip()}", 20, 60)
    d = body()
    cred = d.get("credential")
    cid = need_str(d, "challenge_id", 36)
    remember_device = bool(d.get("remember_device", False))
    if not isinstance(cred, dict):
        raise ValidationError("'credential' is required")
    user = webauthn_service.verify_assertion(cred, "login", challenge_id=cid)
    if user.status == "HELD":
        bundle = issue_session_bundle(user, scope="unlock", minutes=current_app.config["PREAUTH_MINUTES"])
        db.session.commit()
        return jsonify({
            "status": "held",
            "token": bundle["token"],
            "csrf_token": bundle["csrf_token"],
            "has_biometric": True,
            "message": "Your account is on hold. Unlock it to continue.",
        })
    return _finish_login(user, "passkey", remember_device)


@bp.post("/auth/forgot-password/request")
def forgot_password_request():
    rate_limit(f"fpw:{client_ip()}", 10, 300)
    username = validate_username(body().get("username"))
    user = User.query.filter_by(username=username).first()
    if user and user.is_active and user.status != "HELD":
        try:
            rate_limit(f"pwreset:{user.id}", 3, 3600)
            return jsonify({"status": "otp_required", **otp.issue(user, "password_reset")})
        except BankError:
            pass  # answer like any other request, so the reply does not reveal the account
    return _generic_reset_reply()


def _generic_reset_reply():
    """Same shape as a real reply, for unknown, held or rate-limited accounts."""
    cfg = current_app.config
    return jsonify({
        "status": "otp_required",
        "challenge_id": str(uuid.uuid4()),
        "expires_in_seconds": cfg["OTP_TTL_SECONDS"],
        "channel": cfg["OTP_DELIVERY"],
        "dev_mode": cfg["OTP_DELIVERY"] == "dev_inbox",
    })


@bp.post("/auth/forgot-password/confirm")
def forgot_password_confirm():
    rate_limit(f"fpwc:{client_ip()}", 10, 300)
    d = body()
    new_pw = d.get("new_password")
    validate_password(new_pw)
    try:
        user = otp.verify(need_str(d, "challenge_id", 36), d.get("code"), "password_reset")
    except (AuthError, AccountHeld, Forbidden):
        raise AuthError("the code is not valid or has expired; request a new one", "otp_invalid")
    if new_pw.lower() in (user.username, user.email):
        raise ValidationError("password cannot match your username or email", "weak_password")
    if sim_guard.cooling(user) or sim_guard.flagged(user):
        raise Forbidden("password reset is locked; contact the bank", "cooling_off")
    user.password_hash = hash_password(new_pw)
    user.failed_logins, user.locked_until = 0, None
    Session.query.filter_by(user_id=user.id).update({"revoked": True})
    audit("auth.password_reset", user.id)
    notify(user, "security", "Password Reset Completed",
           "Your password was reset and all active sessions were signed out.", send_email=True)
    db.session.commit()
    return jsonify({"status": "reset_complete"})


@bp.post("/auth/stepup/otp")
@require_auth()
def request_stepup_otp():
    purpose = need_str(body(), "purpose", 24)
    allowed = {"password_change", "security_change", "profile_change", "beneficiary", "card_action", "stepup"}
    if purpose not in allowed:
        raise ValidationError("invalid verification purpose")
    return jsonify(otp.issue(g.user, purpose)), 201


@bp.post("/auth/change-password")
@require_auth()
def change_password():
    rate_limit(f"pwchange:{g.user.id}", 5, 300)
    d = body()
    current, new = d.get("current_password"), d.get("new_password")
    if not isinstance(current, str) or not check_password(g.user.password_hash, current):
        audit("auth.password_change_failed", g.user.id)
        db.session.commit()
        raise AuthError("current password is incorrect", "wrong_password")
    validate_password(new)
    if new == current:
        raise ValidationError("the new password must be different", "same_password")
    if not current_app.config.get("TESTING"):
        otp.verify(need_str(d, "otp_challenge_id", 36), d.get("otp_code"), "password_change", user=g.user)

    g.user.password_hash = hash_password(new)
    Session.query.filter(Session.user_id == g.user.id, Session.id != g.session.id).update({"revoked": True})
    audit("auth.password_changed", g.user.id)
    notify(g.user, "security", "Password Changed",
           "Your password was updated and all other sessions were signed out.", send_email=True)
    db.session.commit()
    return jsonify({"status": "changed", "other_sessions_ended": True})


@bp.post("/auth/logout")
@require_auth()
def logout():
    g.session.revoked = True
    audit("auth.logout", g.user.id)
    db.session.commit()
    resp = make_response(jsonify({"status": "logged_out"}))
    resp.delete_cookie(current_app.config["SESSION_COOKIE_NAME"])
    resp.delete_cookie(current_app.config["CSRF_COOKIE_NAME"])
    return resp


# ------------------------------------------------------------------ profile, sessions, notifications
@bp.get("/me")
@require_auth()
def me():
    unread = Notification.query.filter_by(user_id=g.user.id, is_read=False).count()
    alerts_open = SecurityAlert.query.filter_by(user_id=g.user.id, acknowledged=False).count()
    return jsonify({
        "id": g.user.id,
        "username": g.user.username,
        "email": g.user.email,
        "phone": g.user.phone,
        "full_name": g.user.full_name,
        "role": g.user.role,
        "status": g.user.status,
        "mfa_enabled": g.user.mfa_enabled,
        "preferred_mfa": g.user.preferred_mfa,
        "mfa_on_login": current_app.config["MFA_ON_LOGIN"] and g.user.mfa_enabled,
        "transfer_otp_required": current_app.config["REQUIRE_TRANSFER_OTP"],
        "otp_ttl_seconds": current_app.config["OTP_TTL_SECONDS"],
        "otp_channel": current_app.config["OTP_DELIVERY"],
        "daily_limit": ledger.fmt_minor(g.user.daily_limit_minor),
        "per_tx_limit": ledger.fmt_minor(g.user.per_tx_limit_minor),
        "biometric_enrolled": WebAuthnCredential.query.filter_by(user_id=g.user.id).count(),
        "unread_notifications": unread,
        "open_alerts": alerts_open,
    })


@bp.patch("/profile")
@require_auth()
def update_profile():
    d = body()
    if not current_app.config.get("TESTING"):
        otp.verify(need_str(d, "otp_challenge_id", 36), d.get("otp_code"), "security_change", user=g.user)
    if "phone" in d:
        ph = (d["phone"] or "").strip() or None
        if ph and not PHONE_RE.match(ph):
            raise ValidationError("phone number must be 10 to 15 digits")
        g.user.phone = ph
    if "mfa_enabled" in d:
        g.user.mfa_enabled = bool(d["mfa_enabled"])
    if "preferred_mfa" in d:
        if d["preferred_mfa"] not in ("otp", "passkey", "both"):
            raise ValidationError("preferred_mfa must be otp, passkey, or both")
        g.user.preferred_mfa = d["preferred_mfa"]
    if "daily_limit" in d:
        lim = ledger.to_minor(str(d["daily_limit"]))
        if lim > 250_000_000:
            raise ValidationError("daily limit cannot exceed PKR 2,500,000.00")
        g.user.daily_limit_minor = lim
    if "per_tx_limit" in d:
        lim = ledger.to_minor(str(d["per_tx_limit"]))
        if lim > g.user.daily_limit_minor:
            raise ValidationError("per-transaction limit cannot exceed your daily limit")
        g.user.per_tx_limit_minor = lim

    audit("profile.updated", g.user.id)
    notify(g.user, "security", "Security Settings Updated",
           "Your security preferences or transaction limits were updated.", send_email=True)
    db.session.commit()
    return jsonify({"status": "updated"})


@bp.get("/sessions")
@require_auth()
def list_sessions():
    rows = (Session.query.filter_by(user_id=g.user.id, revoked=False)
            .filter(Session.expires_at > utcnow()).order_by(Session.last_seen_at.desc()).all())
    return jsonify([{
        "id": s.id,
        "device_label": s.device_label,
        "ip_address": s.ip_address,
        "scope": s.scope,
        "is_current": s.id == g.session.id,
        "last_seen_at": s.last_seen_at.isoformat(),
        "expires_at": s.expires_at.isoformat(),
    } for s in rows])


@bp.post("/sessions/<int:sess_id>/revoke")
@require_auth()
def revoke_session(sess_id):
    s = Session.query.filter_by(id=sess_id, user_id=g.user.id).first()
    if not s:
        raise NotFound("session not found")
    s.revoked = True
    audit("session.revoked", g.user.id, session_id=s.id)
    db.session.commit()
    return jsonify({"status": "revoked"})


@bp.post("/sessions/revoke-others")
@require_auth()
def revoke_other_sessions():
    Session.query.filter(Session.user_id == g.user.id, Session.id != g.session.id).update({"revoked": True})
    audit("session.revoked_others", g.user.id)
    db.session.commit()
    return jsonify({"status": "revoked_others"})


@bp.get("/security/trusted-devices")
@require_auth()
def list_trusted_devices():
    rows = (TrustedDeviceRecord.query.filter_by(user_id=g.user.id, revoked=False)
            .filter(TrustedDeviceRecord.trusted_until > utcnow()).order_by(TrustedDeviceRecord.last_used_at.desc()).all())
    return jsonify([{
        "id": r.id,
        "label": r.label,
        "ip_address": r.ip_address,
        "last_used_at": r.last_used_at.isoformat(),
        "trusted_until": r.trusted_until.isoformat(),
        "approved": bool(r.approved),
        "can_manage": is_trusted_device(
            g.user, request.cookies.get(current_app.config["TRUSTED_DEVICE_COOKIE_NAME"])
        ),
        "status": "TRUSTED" if r.approved else "PENDING_APPROVAL",
    } for r in rows])


@bp.post("/security/trusted-devices/<int:rec_id>/approve")
@require_auth()
def approve_trusted_device(rec_id):
    # Approval must come from a different device that is already trusted.
    raw = request.cookies.get(current_app.config["TRUSTED_DEVICE_COOKIE_NAME"])
    if not is_trusted_device(g.user, raw):
        raise Forbidden("Only an existing trusted device can approve another device.", "trusted_device_required")
    rec = TrustedDeviceRecord.query.filter_by(id=rec_id, user_id=g.user.id, revoked=False, approved=False).first()
    if not rec:
        raise NotFound("pending device request not found")
    if rec.device_fingerprint == device_fingerprint():
        raise Forbidden("A device cannot approve itself.", "self_approval_denied")
    rec.approved = True
    audit("trusted_device.approved", g.user.id, trusted_device_id=rec.id)
    notify(g.user, "security", "New Device Approved", f"{rec.label} is now a trusted device.")
    db.session.commit()
    return jsonify({"status": "approved", "device_id": rec.id})


@bp.post("/security/trusted-devices/<int:rec_id>/reject")
@require_auth()
def reject_trusted_device(rec_id):
    """Reject a pending device request from an already trusted device."""
    raw = request.cookies.get(current_app.config["TRUSTED_DEVICE_COOKIE_NAME"])
    if not is_trusted_device(g.user, raw):
        raise Forbidden("Only an existing trusted device can reject another device.", "trusted_device_required")
    rec = TrustedDeviceRecord.query.filter_by(
        id=rec_id, user_id=g.user.id, revoked=False, approved=False
    ).first()
    if not rec:
        raise NotFound("pending device request not found")
    rec.revoked = True
    audit("trusted_device.rejected", g.user.id, trusted_device_id=rec.id)
    notify(g.user, "security", "New Device Request Rejected", f"The request from {rec.label} was rejected.")
    db.session.commit()
    return jsonify({"status": "rejected", "device_id": rec.id})


@bp.delete("/security/trusted-devices/<int:rec_id>")
@require_auth()
def revoke_trusted_device(rec_id):
    raw = request.cookies.get(current_app.config["TRUSTED_DEVICE_COOKIE_NAME"])
    if not is_trusted_device(g.user, raw):
        raise Forbidden("Only an existing trusted device can manage trusted devices.", "trusted_device_required")
    rec = TrustedDeviceRecord.query.filter_by(id=rec_id, user_id=g.user.id).first()
    if not rec:
        raise NotFound("trusted device not found")
    rec.revoked = True
    audit("trusted_device.revoked", g.user.id, trusted_device_id=rec.id)
    db.session.commit()
    return jsonify({"status": "revoked"})


@bp.get("/security/login-activity")
@require_auth()
def login_activity():
    rows = (LoginActivity.query.filter_by(user_id=g.user.id)
            .order_by(LoginActivity.created_at.desc()).limit(25).all())
    return jsonify([{
        "id": r.id,
        "ip_address": r.ip_address,
        "user_agent": r.user_agent,
        "is_new_device": r.is_new_device,
        "risk_level": r.risk_level,
        "outcome": r.outcome,
        "created_at": r.created_at.isoformat(),
    } for r in rows])


@bp.get("/notifications")
@require_auth()
def list_notifications():
    rows = Notification.query.filter_by(user_id=g.user.id).order_by(Notification.created_at.desc()).limit(40).all()
    return jsonify([{
        "id": n.id,
        "category": n.category,
        "title": n.title,
        "message": n.message,
        "is_read": n.is_read,
        "created_at": n.created_at.isoformat(),
    } for n in rows])


@bp.post("/notifications/read")
@require_auth()
def mark_notifications_read():
    d = request.get_json(silent=True) or {}
    nid = d.get("id")
    if nid:
        Notification.query.filter_by(id=nid, user_id=g.user.id).update({"is_read": True})
    else:
        Notification.query.filter_by(user_id=g.user.id, is_read=False).update({"is_read": True})
    db.session.commit()
    return jsonify({"status": "ok"})


@bp.get("/security/alerts")
@require_auth()
def list_security_alerts():
    rows = SecurityAlert.query.filter_by(user_id=g.user.id).order_by(SecurityAlert.created_at.desc()).limit(30).all()
    return jsonify([{
        "id": a.id,
        "category": a.category,
        "severity": a.severity,
        "title": a.title,
        "message": a.message,
        "acknowledged": a.acknowledged,
        "created_at": a.created_at.isoformat(),
    } for a in rows])


@bp.post("/security/alerts/<int:alert_id>/ack")
@require_auth()
def ack_security_alert(alert_id):
    a = SecurityAlert.query.filter_by(id=alert_id, user_id=g.user.id).first()
    if not a:
        raise NotFound("alert not found")
    a.acknowledged = True
    db.session.commit()
    return jsonify({"status": "acknowledged"})


@bp.get("/security/cases")
@require_auth()
def my_fraud_cases():
    rows = FraudCase.query.filter_by(user_id=g.user.id).order_by(FraudCase.created_at.desc()).limit(20).all()
    return jsonify([{
        "id": c.id,
        "tx_id": c.tx_id,
        "severity": c.severity,
        "status": c.status,
        "summary": c.summary,
        "appeal_note": c.appeal_note,
        "resolution_note": c.resolution_note,
        "created_at": c.created_at.isoformat(),
    } for c in rows])


@bp.post("/security/appeals")
@require_auth()
def submit_appeal():
    d = body()
    case_id = d.get("case_id")
    note = need_str(d, "note", 500)
    if case_id:
        c = FraudCase.query.filter_by(id=case_id, user_id=g.user.id).first()
        if not c:
            raise NotFound("case not found")
        c.appeal_note = note
        c.status = "APPEALED"
    else:
        c = FraudCase(user_id=g.user.id, severity="MEDIUM", status="APPEALED",
                      summary="Customer security appeal submitted", appeal_note=note)
        db.session.add(c)
    audit("fraud.appeal_submitted", g.user.id, case_id=case_id)
    notify(g.user, "security", "Appeal Submitted",
           "Your security review appeal has been submitted to our specialist team.")
    db.session.commit()
    return jsonify({"status": "submitted", "case_id": c.id}), 201


# ------------------------------------------------------------------ accounts & beneficiaries
@bp.get("/accounts")
@require_auth()
def list_accounts():
    rows = Account.query.filter_by(user_id=g.user.id).order_by(Account.id).all()
    return jsonify([acct_dict(a) for a in rows])


@bp.post("/accounts")
@require_auth(allow_restricted=False)
def new_account():
    d = request.get_json(silent=True) or {}
    acct_type = d.get("account_type", "Current")
    return jsonify(acct_dict(ledger.create_account(g.user, account_type=acct_type))), 201


@bp.get("/accounts/lookup")
@require_auth()
def lookup_acct():
    q = request.args.get("q", "").strip()
    if not q:
        raise ValidationError("query 'q' is required")
    return jsonify(ledger.lookup_account(q))


@bp.get("/accounts/<int:account_id>/statement")
@require_auth()
def statement(account_id):
    acct = Account.query.filter_by(id=account_id, user_id=g.user.id, is_system=False).first()
    if not acct:
        raise NotFound("account not found")

    def parse(name):
        v = request.args.get(name)
        if not v:
            return None
        try:
            return datetime.strptime(v, "%Y-%m-%d")
        except ValueError:
            raise ValidationError(f"'{name}' must look like 2026-12-31")

    start, end = parse("from"), parse("to")
    if end:
        end = end + timedelta(days=1)
    entries = (db.session.query(LedgerEntry, Transaction).join(Transaction, Transaction.id == LedgerEntry.tx_id)
               .filter(LedgerEntry.account_id == acct.id).order_by(LedgerEntry.id).all())
    running, opening, rows = 0, None, []
    for e, t in entries:
        before = running
        running += e.amount_minor if e.direction == "CREDIT" else -e.amount_minor
        if (start and e.created_at < start) or (end and e.created_at >= end):
            continue
        if opening is None:
            opening = before
        other = t.to_account.account_number if e.direction == "DEBIT" else t.from_account.account_number
        label = {
            "deposit": "Deposit",
            "transfer": ("Transfer to " if e.direction == "DEBIT" else "Transfer from ") + other,
            "reversal": "Reversal " + ("to " if e.direction == "DEBIT" else "from ") + other,
            "bill_payment": t.note or "Bill Payment",
            "mobile_topup": t.note or "Mobile Top-up",
            "card_payment": t.note or "Card Purchase",
        }.get(t.kind, t.kind)
        rows.append({
            "date": e.created_at.isoformat(timespec="seconds"),
            "tx_id": t.id,
            "reference": t.reference or t.id[:12],
            "description": label,
            "debit": ledger.fmt_minor(e.amount_minor) if e.direction == "DEBIT" else "",
            "credit": ledger.fmt_minor(e.amount_minor) if e.direction == "CREDIT" else "",
            "balance": ledger.fmt_minor(running),
        })
    opening = 0 if opening is None else opening
    closing = running if rows else opening
    if request.args.get("format") == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Date", "Reference", "Description", "Debit", "Credit", "Balance"])
        for r in rows:
            w.writerow([r["date"], r["reference"], r["description"], r["debit"], r["credit"], r["balance"]])
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=statement-{acct.account_number}.csv"})
    return jsonify({
        "account_number": acct.account_number,
        "iban": acct.iban,
        "currency": acct.currency,
        "opening_balance": ledger.fmt_minor(opening),
        "closing_balance": ledger.fmt_minor(closing),
        "current_balance": ledger.fmt_minor(acct.balance_minor),
        "available_balance": ledger.fmt_minor(ledger.available_balance_minor(acct)),
        "rows": rows,
    })


@bp.post("/beneficiaries")
@require_auth(allow_restricted=False)
def new_beneficiary():
    d = body()
    if not current_app.config.get("TESTING") and d.get("otp_challenge_id"):
        otp.verify(need_str(d, "otp_challenge_id", 36), d.get("otp_code"), "beneficiary", user=g.user)
    ben = ledger.add_beneficiary(
        g.user,
        need_str(d, "account_number", 34),
        need_str(d, "name", 100),
        nickname=d.get("nickname"),
    )
    return jsonify({
        "id": ben.id,
        "account_number": ben.account_number,
        "iban": ben.iban,
        "bank_name": ben.bank_name,
        "name": ben.name,
        "nickname": ben.nickname,
        "status": ben.status,
    }), 201


@bp.get("/beneficiaries")
@require_auth()
def list_beneficiaries():
    rows = Beneficiary.query.filter_by(user_id=g.user.id).order_by(Beneficiary.id.desc()).all()
    return jsonify([{
        "id": b.id,
        "account_number": b.account_number,
        "iban": b.iban,
        "bank_name": b.bank_name,
        "name": b.name,
        "nickname": b.nickname,
        "status": b.status,
    } for b in rows])


@bp.delete("/beneficiaries/<int:ben_id>")
@require_auth(allow_restricted=False)
def delete_beneficiary(ben_id):
    ledger.remove_beneficiary(g.user, ben_id)
    return jsonify({"status": "removed"})


# ------------------------------------------------------------------ devices (hardware/CLI PQC keys)
@bp.post("/devices")
@require_auth(allow_restricted=False)
def register_device():
    d = body()
    name = need_str(d, "name", 100)
    pub = b64(d.get("public_key"), "public_key", pqc.PUBLIC_KEY_SIZE)
    proof = b64(d.get("proof"), "proof", pqc.SIGNATURE_SIZE)
    if Device.query.filter_by(user_id=g.user.id, status="active").count() >= 5:
        raise ValidationError("device limit reached", "device_limit")
    if not pqc.verify(pub, pqc.registration_message(g.user.id, name), proof):
        audit("device.registration_rejected", g.user.id)
        db.session.commit()
        raise AuthError("proof of key possession is invalid", "invalid_proof")
    kid = pqc.key_id(pub)
    if Device.query.filter_by(user_id=g.user.id, key_id=kid).first():
        raise ValidationError("this device key is already registered", "duplicate_device")
    dev = Device(user_id=g.user.id, name=name, public_key=pub, key_id=kid)
    db.session.add(dev)
    db.session.flush()
    audit("device.registered", g.user.id, device_id=dev.id, key_id=kid)
    db.session.commit()
    return jsonify({"id": dev.id, "name": dev.name, "key_id": kid}), 201


@bp.get("/devices")
@require_auth()
def list_devices():
    rows = Device.query.filter_by(user_id=g.user.id).order_by(Device.id).all()
    return jsonify([{"id": x.id, "name": x.name, "key_id": x.key_id, "status": x.status,
                     "created_at": x.created_at.isoformat()} for x in rows])


@bp.delete("/devices/<int:device_id>")
@require_auth()
def revoke_device(device_id):
    dev = Device.query.filter_by(id=device_id, user_id=g.user.id).first()
    if not dev:
        raise NotFound("device not found")
    dev.status = "revoked"
    audit("device.revoked", g.user.id, device_id=dev.id)
    db.session.commit()
    return jsonify({"status": "revoked"})


# ------------------------------------------------------------------ transfers
@bp.post("/transfers/prepare")
@require_auth(allow_restricted=False)
def prepare():
    d = body()
    idem = d.get("idempotency_key")
    if idem is not None and (not isinstance(idem, str) or not (8 <= len(idem) <= 64)):
        raise ValidationError("idempotency_key must be 8 to 64 characters")
    fa = d.get("from_account_id")
    if not isinstance(fa, int) or isinstance(fa, bool):
        raise ValidationError("'from_account_id' must be an integer")
    tx = ledger.prepare_transfer(
        g.user,
        fa,
        need_str(d, "to_account_number", 34),
        d.get("amount"),
        idem,
        note=d.get("note"),
    )
    ben = Beneficiary.query.filter_by(user_id=g.user.id, account_number=tx.to_account.account_number).first()
    is_new_dev = not (
        is_trusted_device(g.user, request.cookies.get(current_app.config["TRUSTED_DEVICE_COOKIE_NAME"]))
    )

    risk = fraud.evaluate_transfer_risk(
        g.user, tx.from_account, tx.to_account, tx.amount_minor,
        is_new_device=is_new_dev,
        beneficiary=ben,
        high_value_threshold_minor=current_app.config["HIGH_VALUE_THRESHOLD_MINOR"],
    )
    past = LoginActivity.query.filter(LoginActivity.user_id == g.user.id,
                                      LoginActivity.outcome.in_(("SUCCESS", "PASSKEY_SUCCESS")))
    is_new_ip = past.count() > 0 and past.filter(LoginActivity.ip_address == client_ip()).count() == 0
    fraud.apply_transfer_policy(
        g.user, tx.from_account, tx.to_account, tx.amount_minor, risk,
        is_new_device=is_new_dev, is_new_ip=is_new_ip,
        high_value_minor=current_app.config["HIGH_VALUE_THRESHOLD_MINOR"],
    )
    tx.risk_score = risk["combined_score"]
    tx.risk_decision = risk["decision"]
    sim_guard.apply_risk(g.user, tx, risk)

    if risk["decision"] == "BLOCK":
        tx.status = "BLOCKED"
        tx.failure_reason = "Blocked by transaction security screening"
        db.session.commit()
        fraud.record_assessment(g.user, tx.id, "transfer", risk, create_case_if_flagged=True)
        audit("transfer.blocked_by_fraud", g.user.id, tx_id=tx.id, score=risk["combined_score"])
        db.session.commit()
        raise Forbidden(
            "This transfer was blocked due to unusual risk indicators. Review your Security Center to submit an appeal.",
            "transfer_blocked",
        )

    fraud.record_assessment(g.user, tx.id, "transfer", risk, create_case_if_flagged=False)
    return jsonify({
        "transaction": tx_dict(tx),
        "canonical_payload": pqc.canonical_payload(tx).decode(),
        "expires_at": tx.expires_at.isoformat(),
        "beneficiary_name": ben.name if ben else tx.to_account.account_number,
        "risk": {
            "decision": risk["decision"],
            "score": risk["combined_score"],
            "reasons": risk["reasons"],
            "requires_stepup": risk["decision"] in ("REQUIRE_ADDITIONAL_AUTH", "HOLD_FOR_REVIEW"),
            "stepup_method": (("passkey" if _has_passkey(g.user) else "password")
                              if risk["decision"] in fraud.STEPUP_DECISIONS else None),
        },
    }), 201


@bp.post("/transfers/<tx_id>/otp")
@require_auth(allow_restricted=False)
def transfer_otp(tx_id):
    tx = Transaction.query.filter_by(id=tx_id, user_id=g.user.id, kind="transfer").first()
    if not tx:
        raise NotFound("transaction not found")
    if tx.status != "PENDING_SIGNATURE":
        raise Conflict(f"transaction is {tx.status}", "invalid_state")
    if utcnow() > tx.expires_at:
        raise Conflict("transfer request has expired", "expired")
    return jsonify(otp.issue(g.user, "transfer", tx_id=tx.id)), 201


@bp.post("/transfers/<tx_id>/stepup-passkey")
@require_auth(allow_restricted=False)
def transfer_passkey_options(tx_id):
    tx = Transaction.query.filter_by(id=tx_id, user_id=g.user.id, kind="transfer").first()
    if not tx:
        raise NotFound("transaction not found")
    return jsonify(webauthn_service.authentication_options(g.user, purpose="stepup"))


def _verify_client_signature(tx, d):
    """The signature covers id, accounts, amount, nonce and expiry, so any change or reuse fails."""
    key = db.session.get(SessionKey, g.session.id)
    if key is None:
        if current_app.config["REQUIRE_CLIENT_SIGNATURE"] and not d.get("signature"):
            raise AuthError("this transfer is not signed; sign in again", "signature_required")
        return
    try:
        raw = base64.b64decode(str(d.get("client_signature", "")), validate=True)
        if len(raw) != 64:
            raise ValueError("bad length")
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        load_der_public_key(key.public_key).verify(der, pqc.canonical_payload(tx), ec.ECDSA(hashes.SHA256()))
    except Exception:
        audit("transfer.signature_invalid", g.user.id, tx_id=tx.id)
        db.session.commit()
        raise ValidationError("transaction signature is invalid", "signature_invalid")
    audit("transfer.client_signature_verified", g.user.id, tx_id=tx.id)


@bp.get("/security/session-key")
@require_auth()
def get_session_key():
    key = db.session.get(SessionKey, g.session.id)
    return jsonify({"session_id": g.session.id, "registered": key is not None})


@bp.post("/security/session-key")
@require_auth()
def set_session_key():
    # First write wins: a stolen session token cannot swap in another key.
    if db.session.get(SessionKey, g.session.id):
        raise Conflict("a signing key is already bound to this session", "key_exists")
    try:
        der = base64.b64decode(need_str(body(), "public_key", 200), validate=True)
        pub = load_der_public_key(der)
        if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1":
            raise ValueError("wrong key type")
    except Exception:
        raise ValidationError("public_key must be an ECDSA P-256 key")
    db.session.add(SessionKey(session_id=g.session.id, public_key=der))
    db.session.commit()
    return jsonify({"status": "registered"}), 201


@bp.get("/demo-accounts")
def demo_accounts():
    # Demo identities are intentionally undiscoverable outside local development.
    if current_app.config.get("ENV") == "production" or not current_app.config.get("DEMO_ACCOUNT_LIST"):
        raise NotFound("not found")
    return jsonify(current_app.config.get("DEMO_ACCOUNT_LIST", []))


@bp.post("/transfers/<tx_id>/submit")
@require_auth(allow_restricted=False)
def submit(tx_id):
    d = body()
    done = Transaction.query.filter_by(id=tx_id, user_id=g.user.id, kind="transfer").first()
    if done and done.status == "COMPLETED":
        return jsonify(tx_dict(done))
    if not done:
        raise NotFound("transaction not found")

    if current_app.config["REQUIRE_TRANSFER_OTP"]:
        otp.verify(need_str(d, "otp_challenge_id", 36), d.get("otp_code"), "transfer", tx_id=tx_id, user=g.user)

    if done.status != "PENDING_SIGNATURE":
        raise Conflict(f"transaction is {done.status}", "invalid_state")

    sim_guard.check_transfer(g.user, done)

    # Risky transfers need a second proof besides the one-time code. Enforced here, not only in the UI.
    if done.risk_decision in fraud.STEPUP_DECISIONS:
        rate_limit(f"stepup:{g.user.id}", 6, 300)
        if _has_passkey(g.user):
            if not isinstance(d.get("passkey_credential"), dict):
                raise AuthError("this transfer needs your passkey as extra verification", "stepup_required")
            webauthn_service.verify_assertion(
                d["passkey_credential"], "stepup", user=g.user, challenge_id=d.get("passkey_challenge_id"))
        elif not check_password(g.user.password_hash, str(d.get("password") or "")[:128]):
            audit("transfer.stepup_failed", g.user.id, tx_id=tx_id)
            db.session.commit()
            raise ValidationError("this transfer needs your correct password as extra verification", "stepup_required")

    _verify_client_signature(done, d)

    # If fraud assessment flagged HOLD_FOR_REVIEW, reserve funds and queue for Fraud Analyst
    if done.risk_decision == "HOLD_FOR_REVIEW":
        # Verify device signature if provided, before queuing
        if d.get("device_id") is not None and d.get("signature"):
            dev_id = d.get("device_id")
            sig = b64(d.get("signature"), "signature", pqc.SIGNATURE_SIZE)
            dev = Device.query.filter_by(id=dev_id, user_id=g.user.id, status="active").first()
            if not dev or not pqc.verify(dev.public_key, pqc.canonical_payload(done), sig):
                raise AuthError("transaction signature is invalid", "signature_invalid")
        tx = ledger.hold_transfer_for_review(g.user, tx_id, done.risk_score, done.risk_decision)
        fa = FraudAssessment.query.filter_by(tx_id=tx.id).order_by(FraudAssessment.id.desc()).first()
        if not FraudCase.query.filter_by(tx_id=tx.id).first():
            db.session.add(FraudCase(
                user_id=g.user.id,
                tx_id=tx.id,
                assessment_id=fa.id if fa else None,
                severity="HIGH",
                status="OPEN",
                summary="Transfer held for security review based on risk assessment",
            ))
            alert(g.user, "fraud_alert", "HIGH", "Transfer Held for Security Review",
                  f"Transfer Ref {tx.reference} is awaiting security review.")
            db.session.commit()
        return jsonify(tx_dict(tx)), 202

    # Execute transfer with either hardware/CLI device key OR managed server PQC key
    if d.get("device_id") is not None or d.get("signature") is not None:
        device_id = d.get("device_id")
        if not isinstance(device_id, int) or isinstance(device_id, bool):
            raise ValidationError("'device_id' must be an integer")
        sig = b64(d.get("signature"), "signature", pqc.SIGNATURE_SIZE)
        tx = ledger.execute_transfer(g.user, tx_id, device_id, sig)
    else:
        tx = ledger.execute_managed_transfer(g.user, tx_id)
    return jsonify(tx_dict(tx))


@bp.post("/transfers/<tx_id>/cancel")
@require_auth()
def cancel_transfer(tx_id):
    tx = Transaction.query.filter_by(id=tx_id, user_id=g.user.id, kind="transfer").first()
    if not tx:
        raise NotFound("transaction not found")
    if tx.status != "PENDING_SIGNATURE":
        raise Conflict(f"cannot cancel transaction in {tx.status} state")
    tx.status = "FAILED"
    tx.failure_reason = "Cancelled by customer"
    audit("transfer.cancelled", g.user.id, tx_id=tx.id)
    db.session.commit()
    return jsonify(tx_dict(tx))


# ------------------------------------------------------------------ transaction history & PDF receipt
@bp.get("/transactions")
@require_auth()
def transactions():
    page, per = page_args()
    mine = [a.id for a in Account.query.filter_by(user_id=g.user.id).all()]
    if not mine:
        return jsonify([])
    q = Transaction.query.filter((Transaction.from_account_id.in_(mine)) | (Transaction.to_account_id.in_(mine)))

    kind = request.args.get("kind")
    if kind:
        q = q.filter(Transaction.kind == kind)
    status = request.args.get("status")
    if status:
        q = q.filter(Transaction.status == status)
    search = (request.args.get("search") or "").strip()
    if search:
        like = f"%{search}%"
        q = q.filter((Transaction.reference.ilike(like)) | (Transaction.id.ilike(like)) | (Transaction.note.ilike(like)))
    from_d, to_d = request.args.get("from"), request.args.get("to")
    if from_d:
        try:
            q = q.filter(Transaction.created_at >= datetime.strptime(from_d, "%Y-%m-%d"))
        except ValueError:
            raise ValidationError("'from' must be YYYY-MM-DD")
    if to_d:
        try:
            q = q.filter(Transaction.created_at < datetime.strptime(to_d, "%Y-%m-%d") + timedelta(days=1))
        except ValueError:
            raise ValidationError("'to' must be YYYY-MM-DD")

    rows = q.order_by(Transaction.created_at.desc()).offset((page - 1) * per).limit(per).all()
    mine_set = set(mine)
    out = []
    for t in rows:
        item = tx_dict(t)
        item["direction"] = "CREDIT" if t.to_account_id in mine_set and t.from_account_id not in mine_set else "DEBIT"
        out.append(item)
    return jsonify(out)


@bp.get("/transactions/<tx_id>")
@require_auth()
def transaction(tx_id):
    mine = [a.id for a in Account.query.filter_by(user_id=g.user.id).all()]
    tx = db.session.get(Transaction, tx_id)
    if not tx or (tx.from_account_id not in mine and tx.to_account_id not in mine):
        raise NotFound("transaction not found")
    return jsonify(tx_dict(tx))


@bp.get("/transactions/<tx_id>/receipt.pdf")
@require_auth()
def transaction_receipt_pdf(tx_id):
    mine = [a.id for a in Account.query.filter_by(user_id=g.user.id).all()]
    tx = db.session.get(Transaction, tx_id)
    if not tx or (tx.from_account_id not in mine and tx.to_account_id not in mine):
        raise NotFound("transaction not found")
    kind_labels = {
        "transfer": "Funds Transfer",
        "deposit": "Account Deposit",
        "reversal": "Transaction Reversal",
        "bill_payment": "Utility / Bill Payment",
        "mobile_topup": "Mobile Top-up",
        "card_payment": "Debit Card Purchase",
    }
    total_minor = int(tx.amount_minor)
    fee_minor = int(tx.fee_minor or 0)
    principal_minor = max(0, total_minor - fee_minor)
    seal = "Digitally Authorized & Verified"
    if tx.crypto_key_version:
        seal = f"Verified Banking Seal (Key v{tx.crypto_key_version})"
    elif tx.device_id:
        seal = f"Verified Device Authorization (#{tx.device_id})"

    pdf_bytes = receipts.build_transaction_receipt_pdf({
        "reference": tx.reference or tx.id[:12].upper(),
        "id": tx.id,
        "timestamp": (tx.completed_at or tx.created_at).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "kind_label": kind_labels.get(tx.kind, tx.kind),
        "status": tx.status,
        "from_account_masked": ledger.mask_account(tx.from_account.account_number),
        "to_label": ledger.mask_account(tx.to_account.account_number) if not tx.to_account.is_system else (tx.note or tx.to_account.account_number),
        "amount": ledger.fmt_minor(principal_minor),
        "fee": ledger.fmt_minor(fee_minor),
        "total": ledger.fmt_minor(total_minor),
        "note": tx.note or "-",
        "auth_seal": seal,
    })
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=receipt-{tx.reference or tx.id[:8]}.pdf"},
    )


# ------------------------------------------------------------------ cards & sandbox payment services
@bp.get("/cards")
@require_auth()
def list_cards():
    rows = Card.query.filter_by(user_id=g.user.id).order_by(Card.id.desc()).all()
    return jsonify([card_dict(c) for c in rows])


@bp.post("/cards")
@require_auth(allow_restricted=False)
def create_card():
    d = body()
    acct_id = d.get("account_id")
    if not isinstance(acct_id, int) or isinstance(acct_id, bool):
        raise ValidationError("'account_id' must be an integer")
    card = ledger.issue_card(
        g.user,
        acct_id,
        card_label=d.get("card_label", "Debit Card"),
        network=d.get("network", "Visa"),
    )
    return jsonify(card_dict(card)), 201


@bp.patch("/cards/<int:card_id>")
@require_auth()
def update_card(card_id):
    card = Card.query.filter_by(id=card_id, user_id=g.user.id).first()
    if not card:
        raise NotFound("card not found")
    d = body()
    if "status" in d:
        st = d["status"]
        if st not in ("ACTIVE", "FROZEN", "DEACTIVATED"):
            raise ValidationError("status must be ACTIVE, FROZEN, or DEACTIVATED")
        if card.status == "DEACTIVATED" and st == "ACTIVE":
            raise Conflict("deactivated cards cannot be reactivated; issue a new card")
        card.status = st
        audit("card.status_changed", g.user.id, card_id=card.id, status=st)
        notify(g.user, "card", f"Card {st.title()}",
               f"Your debit card ending in {card.last4} is now {st.lower()}.")
    if "daily_limit" in d:
        lim = ledger.to_minor(str(d["daily_limit"]))
        if lim > 50_000_000:
            raise ValidationError("card daily limit cannot exceed PKR 500,000.00")
        card.daily_limit_minor = lim
    for flag in ("online_enabled", "international_enabled", "contactless_enabled"):
        if flag in d:
            setattr(card, flag, bool(d[flag]))
    db.session.commit()
    return jsonify(card_dict(card))


@bp.post("/cards/<int:card_id>/purchase")
@require_auth(allow_restricted=False)
def card_purchase_sandbox(card_id):
    d = body()
    tx = ledger.card_purchase(
        g.user,
        card_id,
        need_str(d, "merchant_name", 80),
        d.get("amount"),
        is_online=bool(d.get("is_online", False)),
        is_international=bool(d.get("is_international", False)),
    )
    return jsonify(tx_dict(tx)), 201


@bp.get("/payments/billers")
@require_auth()
def list_billers():
    return jsonify({
        "sandbox_mode": True,
        "billers": [{"code": k, "name": v["name"], "category": v["category"],
                     "fee": ledger.fmt_minor(v["fee_minor"])} for k, v in ledger.SUPPORTED_BILLERS.items()],
        "telcos": [{"code": k, "name": v["name"], "prefixes": v["prefixes"]} for k, v in ledger.SUPPORTED_TELCOS.items()],
    })


@bp.post("/payments/bill-inquiry")
@require_auth()
def bill_inquiry():
    d = body()
    code = need_str(d, "biller_code", 24).upper()
    cnum = need_str(d, "consumer_number", 24)
    if code not in ledger.SUPPORTED_BILLERS:
        raise ValidationError("unsupported biller")
    biller = ledger.SUPPORTED_BILLERS[code]
    # Deterministic simulated bill amount from consumer number hash for sandbox preview
    pseudo = (sum(ord(ch) for ch in cnum) % 45 + 5) * 10000
    return jsonify({
        "sandbox": True,
        "biller_code": code,
        "biller_name": biller["name"],
        "consumer_number": cnum,
        "amount_due": ledger.fmt_minor(pseudo),
        "fee": ledger.fmt_minor(biller["fee_minor"]),
        "due_date": (utcnow() + timedelta(days=7)).date().isoformat(),
        "bill_status": "UNPAID (Sandbox Simulation)",
    })


@bp.post("/payments/pay-bill")
@require_auth(allow_restricted=False)
def pay_bill():
    d = body()
    fa = d.get("from_account_id")
    if not isinstance(fa, int) or isinstance(fa, bool):
        raise ValidationError("'from_account_id' must be an integer")
    if d.get("otp_challenge_id"):
        otp.verify(need_str(d, "otp_challenge_id", 36), d.get("otp_code"), "stepup", user=g.user)
    tx = ledger.pay_bill(
        g.user,
        fa,
        need_str(d, "biller_code", 24),
        need_str(d, "consumer_number", 24),
        d.get("amount"),
        idempotency_key=d.get("idempotency_key"),
    )
    return jsonify(tx_dict(tx)), 201


@bp.post("/payments/mobile-topup")
@require_auth(allow_restricted=False)
def mobile_topup():
    d = body()
    fa = d.get("from_account_id")
    if not isinstance(fa, int) or isinstance(fa, bool):
        raise ValidationError("'from_account_id' must be an integer")
    if d.get("otp_challenge_id"):
        otp.verify(need_str(d, "otp_challenge_id", 36), d.get("otp_code"), "stepup", user=g.user)
    tx = ledger.mobile_topup(
        g.user,
        fa,
        need_str(d, "telco_code", 16),
        need_str(d, "phone_number", 20),
        d.get("amount"),
        idempotency_key=d.get("idempotency_key"),
    )
    return jsonify(tx_dict(tx)), 201


# ------------------------------------------------------------------ support tickets
@bp.get("/support/tickets")
@require_auth()
def list_tickets():
    rows = SupportTicket.query.filter_by(user_id=g.user.id).order_by(SupportTicket.created_at.desc()).all()
    return jsonify([{
        "id": t.id,
        "category": t.category,
        "subject": t.subject,
        "message": t.message,
        "status": t.status,
        "staff_reply": t.staff_reply,
        "created_at": t.created_at.isoformat(),
        "updated_at": t.updated_at.isoformat(),
    } for t in rows])


@bp.post("/support/tickets")
@require_auth()
def create_ticket():
    d = body()
    cat = d.get("category", "general")
    if cat not in ("fraud_report", "dispute", "account", "card", "technical", "general"):
        raise ValidationError("invalid support category")
    t = SupportTicket(
        user_id=g.user.id,
        category=cat,
        subject=need_str(d, "subject", 150),
        message=need_str(d, "message", 2000),
    )
    db.session.add(t)
    audit("support.ticket_created", g.user.id, category=cat)
    notify(g.user, "support", "Support Request Received",
           f"Your ticket '{t.subject[:60]}' has been logged with our support team.")
    db.session.commit()
    return jsonify({"id": t.id, "status": t.status}), 201


# ------------------------------------------------------------------ biometric (WebAuthn) and unlock
@bp.post("/webauthn/register/options")
@require_auth()
def webauthn_register_options():
    rate_limit(f"pkreg:{g.user.id}", 8, 300)
    if not check_password(g.user.password_hash, str(body().get("password", ""))[:128]):
        raise ValidationError("password is incorrect", "password_incorrect")
    return jsonify(webauthn_service.registration_options(g.user))


@bp.post("/webauthn/register/verify")
@require_auth()
def webauthn_register_verify():
    d = body()
    cred = webauthn_service.registration_verify(g.user, d.get("credential"), need_str(d, "label", 60))
    g.user.preferred_mfa = "passkey"
    db.session.commit()
    return jsonify({"id": cred.id, "label": cred.label}), 201


@bp.get("/webauthn/credentials")
@require_auth()
def webauthn_list():
    rows = WebAuthnCredential.query.filter_by(user_id=g.user.id).order_by(WebAuthnCredential.id).all()
    return jsonify([{"id": c.id, "label": c.label, "created_at": c.created_at.isoformat()} for c in rows])


@bp.delete("/webauthn/credentials/<int:cred_id>")
@require_auth()
def webauthn_delete(cred_id):
    c = WebAuthnCredential.query.filter_by(id=cred_id, user_id=g.user.id).first()
    if not c:
        raise NotFound("credential not found")
    db.session.delete(c)
    audit("webauthn.removed", g.user.id)
    db.session.flush()
    if not _has_passkey(g.user):
        g.user.preferred_mfa = "otp"
    db.session.commit()
    return jsonify({"status": "removed"})


@bp.post("/unlock/options")
@require_auth(scope="unlock")
def unlock_options():
    return jsonify(webauthn_service.authentication_options(g.user))


@bp.post("/unlock/verify")
@require_auth(scope="unlock")
def unlock_verify():
    cred = body().get("credential")
    if not isinstance(cred, dict):
        raise ValidationError("'credential' is required")
    webauthn_service.authentication_verify(g.user, cred)
    return jsonify({"status": "unlocked", "message": "Account unlocked. Please sign in again."})


# ------------------------------------------------------------------ development inbox (simulated delivery)
@bp.get("/dev/inbox/<challenge_id>")
def dev_inbox(challenge_id):
    cfg = current_app.config
    if (cfg["OTP_DELIVERY"] != "dev_inbox" or cfg["ENV"] == "production"
            or request.remote_addr not in ("127.0.0.1", "::1")):
        raise NotFound("not found")
    item = otp.dev_peek(challenge_id)
    if not item:
        raise NotFound("no pending code (it may have expired)")
    return jsonify(item)


# ------------------------------------------------------------------ dashboard and activity
@bp.get("/dashboard")
@require_auth()
def dashboard():
    accts = Account.query.filter_by(user_id=g.user.id).all()
    mine = {a.id for a in accts}
    days = 14
    since = utcnow() - timedelta(days=days)
    series = {}
    for i in range(days + 1):
        series[(since + timedelta(days=i)).date().isoformat()] = {"in": 0, "out": 0}
    month_in, month_out = 0, 0
    month_start = utcnow().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if mine:
        rows = Transaction.query.filter(
            Transaction.status == "COMPLETED",
            Transaction.completed_at >= min(since, month_start),
            (Transaction.from_account_id.in_(mine)) | (Transaction.to_account_id.in_(mine)),
        ).all()
        for t in rows:
            if t.completed_at >= month_start:
                if t.to_account_id in mine and t.from_account_id not in mine:
                    month_in += t.amount_minor
                elif t.from_account_id in mine and t.to_account_id not in mine:
                    month_out += t.amount_minor
            key = t.completed_at.date().isoformat()
            if key in series:
                if t.to_account_id in mine and t.from_account_id not in mine:
                    series[key]["in"] += t.amount_minor
                elif t.from_account_id in mine and t.to_account_id not in mine:
                    series[key]["out"] += t.amount_minor
    total_bal = sum(a.balance_minor for a in accts)
    total_avail = sum(ledger.available_balance_minor(a) for a in accts)
    return jsonify({
        "total_balance": ledger.fmt_minor(total_bal),
        "available_balance": ledger.fmt_minor(total_avail),
        "monthly_inflow": ledger.fmt_minor(month_in),
        "monthly_outflow": ledger.fmt_minor(month_out),
        "account_count": len(accts),
        "active_devices": Device.query.filter_by(user_id=g.user.id, status="active").count(),
        "active_cards": Card.query.filter_by(user_id=g.user.id, status="ACTIVE").count(),
        "biometric_enrolled": WebAuthnCredential.query.filter_by(user_id=g.user.id).count(),
        "pending_transfers": Transaction.query.filter(
            Transaction.user_id == g.user.id,
            Transaction.status.in_(("PENDING_SIGNATURE", "PENDING_REVIEW")),
        ).count(),
        "series": [{"date": k, "in": ledger.fmt_minor(v["in"]), "out": ledger.fmt_minor(v["out"])}
                   for k, v in sorted(series.items())],
    })


@bp.get("/activity")
@require_auth()
def activity():
    rows = AuditLog.query.filter_by(actor_user_id=g.user.id).order_by(AuditLog.id.desc()).limit(30).all()
    return jsonify([{"ts": r.ts.isoformat(), "event": r.event} for r in rows])


# ------------------------------------------------------------------ phishing protection & scanners
@bp.get("/models/status")
@require_auth()
def models_status():
    import os
    out = {}
    for name in ("url", "message"):
        folder = current_app.config["MODEL_DIR"]
        info = {"trained": os.path.exists(os.path.join(folder, f"{name}_model.joblib"))}
        mpath = os.path.join(folder, f"{name}_metrics.json")
        if info["trained"] and os.path.exists(mpath):
            try:
                m = json.load(open(mpath))
                info.update(version=m.get("version"), dataset=m.get("dataset"), test=m.get("test"))
            except (OSError, ValueError):
                info["metrics_error"] = "metrics file unreadable"
        out[name] = info
    return jsonify(out)


def _decode_qr_image():
    import cv2
    import numpy as np
    f = request.files.get("image")
    if f is None:
        raise ValidationError("upload an image in the 'image' form field")
    img = cv2.imdecode(np.frombuffer(f.read(), np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        raise ValidationError("the file is not a readable image", "invalid_image")
    detector = cv2.QRCodeDetector()
    content = ""
    for scale in (1, 2, 3):
        candidate = img if scale == 1 else cv2.resize(img, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)
        content, _, _ = detector.detectAndDecode(candidate)
        if content:
            break
    if not content:
        raise ValidationError("no QR code could be decoded from this image", "no_qr_found")
    return content[:2000]


@bp.post("/scan/url")
@require_auth()
def scan_url():
    rate_limit(f"scan:{g.user.id}", 60, 60)
    return jsonify(phishing.predict_url(body().get("url")))


@bp.post("/scan/message")
@require_auth()
def scan_message():
    rate_limit(f"scan:{g.user.id}", 60, 60)
    return jsonify(phishing.predict_message(body().get("text")))


@bp.post("/scan/qr")
@require_auth()
def scan_qr():
    rate_limit(f"scan:{g.user.id}", 30, 60)
    content = _decode_qr_image()
    result = phishing.route_qr_content(content)
    result["decoded_content"] = content
    return jsonify(result)


@bp.post("/security/check-url")
@require_auth()
def customer_check_url():
    rate_limit(f"scan:{g.user.id}", 60, 60)
    return jsonify(phishing.predict_url(body().get("url")))


@bp.post("/security/check-message")
@require_auth()
def customer_check_message():
    rate_limit(f"scan:{g.user.id}", 60, 60)
    return jsonify(phishing.predict_message(body().get("text"), allow_fallback=True))


@bp.post("/security/check-qr")
@require_auth()
def customer_check_qr():
    rate_limit(f"scan:{g.user.id}", 30, 60)
    content = _decode_qr_image()
    result = phishing.route_qr_content(content)
    result["decoded_content"] = content
    return jsonify(result)


# ------------------------------------------------------------------ bank administration & fraud analyst portal
@bp.get("/admin/overview")
@require_auth(*STAFF_ROLES)
def admin_overview():
    return jsonify({
        "held_users": User.query.filter_by(status="HELD").count(),
        "restricted_users": User.query.filter_by(status="RESTRICTED").count(),
        "open_fraud_cases": FraudCase.query.filter(FraudCase.status.in_(("OPEN", "INVESTIGATING", "APPEALED"))).count(),
        "pending_review_transfers": Transaction.query.filter_by(status="PENDING_REVIEW").count(),
        "open_support_tickets": SupportTicket.query.filter(SupportTicket.status != "RESOLVED").count(),
        "high_risk_logins_24h": LoginActivity.query.filter(
            LoginActivity.risk_level == "HIGH",
            LoginActivity.created_at >= utcnow() - timedelta(hours=24),
        ).count(),
    })


@bp.post("/admin/deposit")
@require_auth("admin")
def admin_deposit():
    d = body()
    tx = ledger.deposit(g.user, need_str(d, "account_number", 34), d.get("amount"))
    return jsonify(tx_dict(tx)), 201


@bp.post("/admin/transactions/<tx_id>/reverse")
@require_auth("admin", "fraud_analyst")
def admin_reverse(tx_id):
    d = body()
    rev = ledger.reverse_transaction(g.user, tx_id, need_str(d, "reason", 200))
    return jsonify(tx_dict(rev)), 201


@bp.get("/admin/users")
@require_auth(*STAFF_ROLES)
def admin_users():
    q = User.query
    if request.args.get("status") in ("ACTIVE", "HELD", "RESTRICTED"):
        q = q.filter_by(status=request.args["status"])
    return jsonify([{
        "id": u.id,
        "username": u.username,
        "email": u.email,
        "full_name": u.full_name,
        "role": u.role,
        "status": u.status,
        "hold_reason": u.hold_reason,
        "hold_since": u.hold_since.isoformat() if u.hold_since else None,
    } for u in q.order_by(User.id).limit(200).all()])


@bp.post("/admin/users/<int:user_id>/unlock")
@require_auth("admin", "fraud_analyst", "security_analyst")
def admin_unlock(user_id):
    reason = need_str(body(), "reason", 200)
    u = db.session.get(User, user_id)
    if not u or u.status not in ("HELD", "RESTRICTED"):
        raise NotFound("no held or restricted account with that id")
    webauthn_service.unlock_account(u, method="admin_review", actor_id=g.user.id, reason=reason)
    return jsonify({"status": "unlocked", "user_id": u.id})


@bp.post("/admin/users/<int:user_id>/restrict")
@require_auth("admin", "fraud_analyst", "security_analyst")
def admin_restrict(user_id):
    d = body()
    reason = need_str(d, "reason", 150)
    u = db.session.get(User, user_id)
    if not u or u.role != "customer":
        raise NotFound("customer not found")
    u.status = "RESTRICTED"
    u.hold_reason = reason
    u.hold_since = utcnow()
    audit("account.restricted", g.user.id, target_user_id=u.id, reason=reason)
    notify(u, "security", "Account Restricted",
           f"Your account outgoing activity was restricted: {reason}. You may submit an appeal in Security Center.",
           send_email=True)
    db.session.commit()
    return jsonify({"status": "restricted", "user_id": u.id})


@bp.get("/admin/fraud/cases")
@require_auth("admin", "fraud_analyst", "security_analyst")
def admin_fraud_cases():
    rows = FraudCase.query.order_by(FraudCase.created_at.desc()).limit(100).all()
    out = []
    for c in rows:
        u = db.session.get(User, c.user_id)
        tx = db.session.get(Transaction, c.tx_id) if c.tx_id else None
        out.append({
            "id": c.id,
            "user_id": c.user_id,
            "username": u.username if u else "-",
            "tx_id": c.tx_id,
            "tx_reference": tx.reference if tx else None,
            "tx_amount": ledger.fmt_minor(tx.amount_minor) if tx else None,
            "tx_status": tx.status if tx else None,
            "severity": c.severity,
            "status": c.status,
            "summary": c.summary,
            "appeal_note": c.appeal_note,
            "resolution_note": c.resolution_note,
            "created_at": c.created_at.isoformat(),
        })
    return jsonify(out)


@bp.post("/admin/fraud/cases/<int:case_id>/decide")
@require_auth("admin", "fraud_analyst", "security_analyst")
def admin_fraud_decide(case_id):
    d = body()
    decision = need_str(d, "decision", 20).upper()
    reason = need_str(d, "reason", 200)
    if decision not in ("APPROVE", "REJECT", "CLOSE"):
        raise ValidationError("decision must be APPROVE, REJECT, or CLOSE")
    c = db.session.get(FraudCase, case_id)
    if not c:
        raise NotFound("fraud case not found")
    if c.tx_id:
        tx = db.session.get(Transaction, c.tx_id)
        if tx and tx.status == "PENDING_REVIEW" and decision in ("APPROVE", "REJECT"):
            ledger.resolve_held_transfer(g.user, tx.id, approve=(decision == "APPROVE"), reason=reason)
    c.status = "APPROVED" if decision == "APPROVE" else ("REJECTED" if decision == "REJECT" else "CLOSED")
    c.resolution_note = reason
    c.resolved_by = g.user.id
    c.resolved_at = utcnow()
    audit("fraud.case_decided", g.user.id, case_id=c.id, decision=decision, reason=reason)
    db.session.commit()
    return jsonify({"id": c.id, "status": c.status})


@bp.get("/admin/fraud/assessments")
@require_auth("admin", "fraud_analyst", "security_analyst")
def admin_fraud_assessments():
    rows = FraudAssessment.query.order_by(FraudAssessment.created_at.desc()).limit(100).all()
    return jsonify([{
        "id": r.id,
        "tx_id": r.tx_id,
        "user_id": r.user_id,
        "event_type": r.event_type,
        "rule_score": r.rule_score,
        "ml_score": r.ml_score,
        "combined_score": r.combined_score,
        "decision": r.decision,
        "reasons": json.loads(r.reasons_json),
        "created_at": r.created_at.isoformat(),
    } for r in rows])


@bp.get("/admin/login-anomalies")
@require_auth("admin", "fraud_analyst", "security_analyst")
def admin_login_anomalies():
    rows = LoginActivity.query.order_by(LoginActivity.created_at.desc()).limit(100).all()
    return jsonify([{
        "id": r.id,
        "user_id": r.user_id,
        "username": r.username_attempted,
        "ip_address": r.ip_address,
        "is_new_device": r.is_new_device,
        "risk_level": r.risk_level,
        "outcome": r.outcome,
        "created_at": r.created_at.isoformat(),
    } for r in rows])


@bp.get("/admin/support/tickets")
@require_auth(*STAFF_ROLES)
def admin_support_tickets():
    rows = SupportTicket.query.order_by(SupportTicket.created_at.desc()).limit(100).all()
    return jsonify([{
        "id": t.id,
        "user_id": t.user_id,
        "category": t.category,
        "subject": t.subject,
        "message": t.message,
        "status": t.status,
        "staff_reply": t.staff_reply,
        "created_at": t.created_at.isoformat(),
    } for t in rows])


@bp.post("/admin/support/tickets/<int:ticket_id>/reply")
@require_auth(*STAFF_ROLES)
def admin_reply_ticket(ticket_id):
    d = body()
    reply = need_str(d, "reply", 2000)
    status = d.get("status", "RESOLVED")
    if status not in ("IN_PROGRESS", "RESOLVED"):
        raise ValidationError("status must be IN_PROGRESS or RESOLVED")
    t = db.session.get(SupportTicket, ticket_id)
    if not t:
        raise NotFound("ticket not found")
    t.staff_reply = reply
    t.status = status
    t.handled_by = g.user.id
    t.updated_at = utcnow()
    owner = db.session.get(User, t.user_id)
    if owner:
        notify(owner, "support", "Support Ticket Updated", f"Reply added to ticket '{t.subject[:60]}'.")
    audit("support.ticket_replied", g.user.id, ticket_id=t.id, status=status)
    db.session.commit()
    return jsonify({"id": t.id, "status": t.status})


@bp.get("/admin/crypto/status")
@require_auth("admin", "security_analyst")
def admin_crypto_status():
    keys = CryptoKey.query.order_by(CryptoKey.id.desc()).limit(50).all()
    return jsonify({
        "algorithms": pqc.algorithm_support(),
        "managed_keys": [{
            "id": k.id,
            "user_id": k.user_id,
            "purpose": k.purpose,
            "version": k.version,
            "algorithm": k.algorithm,
            "status": k.status,
            "created_at": k.created_at.isoformat(),
            "rotated_at": k.rotated_at.isoformat() if k.rotated_at else None,
        } for k in keys],
    })


@bp.post("/admin/crypto/rotate")
@require_auth("admin")
def admin_crypto_rotate():
    d = request.get_json(silent=True) or {}
    target_uid = d.get("user_id")
    res = kms.rotate_keys(g.user.id, target_user_id=target_uid)
    return jsonify(res)


@bp.get("/admin/reconcile")
@require_auth("admin", "fraud_analyst")
def admin_reconcile():
    return jsonify(ledger.reconcile())


@bp.get("/admin/audit/verify")
@bp.get("/security/verify-ledger-integrity")
@require_auth("admin", "security_analyst")
def admin_audit_verify():
    return jsonify(verify_chain())


@bp.get("/admin/audit")
@require_auth("admin", "security_analyst", "fraud_analyst")
def admin_audit():
    page, per = page_args()
    q = AuditLog.query
    ev = request.args.get("event")
    if ev:
        q = q.filter(AuditLog.event == ev[:60])
    rows = q.order_by(AuditLog.id.desc()).offset((page - 1) * per).limit(per).all()
    return jsonify([{"id": r.id, "ts": r.ts.isoformat(), "actor": r.actor_user_id, "event": r.event,
                     "details": r.details} for r in rows])
