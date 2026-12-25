"""Protection against SIM-swap account takeover. The telco check is SIMULATED."""
import hashlib
import hmac
import secrets
from datetime import timedelta

from flask import Blueprint, current_app, request

from .audit import audit
from .errors import Forbidden
from .extensions import db
from .models import LoginActivity, Session, Transaction, User, WebAuthnCredential, utcnow
from .notifications import alert, notify

bp = Blueprint("sim_guard", __name__, url_prefix="/api/v1/security")

# Changes and payments that are locked while cooling off (POST, PATCH, PUT, DELETE only).
LOCKED_PATHS = ("/api/v1/beneficiaries", "/api/v1/auth/change-password", "/api/v1/profile",
                "/api/v1/devices", "/api/v1/webauthn/", "/api/v1/payments/",
                "/api/v1/security/trusted-devices")


class SimState(db.Model):
    __tablename__ = "sim_state"
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), primary_key=True)
    sim_iccid_hash = db.Column(db.String(64))
    last_sim_swap_at = db.Column(db.DateTime)
    cooling_until = db.Column(db.DateTime)


class SecurityEvent(db.Model):
    __tablename__ = "security_events"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    event_type = db.Column(db.String(32), nullable=False)
    freeze_token_hash = db.Column(db.String(64), unique=True)
    freeze_expires_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)


def _state(user):
    row = db.session.get(SimState, user.id)
    if row is None:
        row = SimState(user_id=user.id)
        db.session.add(row)
        db.session.flush()
    return row


def hours_since_swap(user):
    row = db.session.get(SimState, user.id)
    if not row or not row.last_sim_swap_at:
        return None
    return (utcnow() - row.last_sim_swap_at).total_seconds() / 3600


def flagged(user):
    """HIGH_RISK_SIM_SWAP: the SIM changed recently."""
    hours = hours_since_swap(user)
    return hours is not None and hours < current_app.config["SIM_SWAP_WINDOW_HOURS"]


def cooling(user):
    row = db.session.get(SimState, user.id)
    return bool(row and row.cooling_until and row.cooling_until > utcnow())


def has_passkey(user):
    return WebAuthnCredential.query.filter_by(user_id=user.id).count() > 0


def start_cooling(user, event_type):
    """Starts the lock, records the event and sends a freeze link. Returns the link."""
    now = utcnow()
    _state(user).cooling_until = now + timedelta(hours=current_app.config["COOLING_HOURS"])
    token = secrets.token_urlsafe(32)
    db.session.add(SecurityEvent(
        user_id=user.id, event_type=event_type,
        freeze_token_hash=hashlib.sha256(token.encode()).hexdigest(),
        freeze_expires_at=now + timedelta(hours=48)))
    link = f"{current_app.config['PUBLIC_BASE_URL']}/api/v1/security/freeze/{token}"
    alert(user, event_type, "HIGH", "Cooling-off period started",
          "A new device or SIM change was detected. Some actions are locked for now.")
    notify(user, "security", "Was this you?", f"If not, freeze your account: {link}", send_email=True)
    audit(f"security.{event_type}", user.id)
    return link


def record_sim(user, iccid):
    """Simulated telco check. A different SIM number than last time means a swap."""
    key = current_app.config["SECRET_KEY"].encode()
    digest = hmac.new(key, iccid.encode(), hashlib.sha256).hexdigest()
    row = _state(user)
    link = None
    if row.sim_iccid_hash and row.sim_iccid_hash != digest:
        row.last_sim_swap_at = utcnow()
        Session.query.filter_by(user_id=user.id).update({"revoked": True})
        link = start_cooling(user, "sim_swap")
    row.sim_iccid_hash = digest
    db.session.commit()
    return link


def on_new_session(user):
    """Called before a full session is created: an unfamiliar device starts the lock."""
    from .security import is_known_device_fingerprint
    used_before = LoginActivity.query.filter(
        LoginActivity.user_id == user.id,
        LoginActivity.outcome.in_(("SUCCESS", "PASSKEY_SUCCESS"))).count() > 0
    if used_before and not is_known_device_fingerprint(user):
        start_cooling(user, "new_device")


def enforce_request(user):
    if (request.method in ("POST", "PUT", "PATCH", "DELETE")
            and (request.path.startswith(LOCKED_PATHS) or request.path.endswith("/purchase"))
            and cooling(user)):  # freezing a card stays allowed
        raise Forbidden("this action is locked during the security cooling-off period", "cooling_off")


def check_otp(user, purpose):
    """After a SIM change, a code alone proves nothing."""
    if flagged(user) and not (purpose == "transfer" and has_passkey(user)):
        raise Forbidden("codes are disabled after a SIM change; use your passkey", "passkey_required")


def check_transfer(user, tx):
    if flagged(user) and not has_passkey(user):
        raise Forbidden("a passkey is required after a SIM change; contact the bank", "passkey_required")
    if not cooling(user):
        return
    spent = db.session.query(db.func.coalesce(db.func.sum(Transaction.amount_minor), 0)).filter(
        Transaction.user_id == user.id, Transaction.kind == "transfer",
        Transaction.status.in_(("COMPLETED", "PENDING_REVIEW")),
        Transaction.created_at >= utcnow() - timedelta(hours=current_app.config["COOLING_HOURS"])).scalar()
    if spent + tx.amount_minor > current_app.config["COOLING_CAP_MINOR"]:
        raise Forbidden("this is above the transfer limit for the cooling-off period", "cooling_cap")


def apply_risk(user, tx, risk):
    """Adds the SIM and new-device signals to the fraud result."""
    if not (flagged(user) or cooling(user)):
        return
    hours = hours_since_swap(user)
    risk["reasons"] = list(risk["reasons"]) + [
        f"SIM changed {hours:.0f} hours ago" if flagged(user) else "Cooling-off period is active"]
    if risk["decision"] == "ALLOW":
        risk["decision"] = "REQUIRE_ADDITIONAL_AUTH"
    risk["combined_score"] = max(risk["combined_score"], 65 if flagged(user) else 35)
    tx.risk_score, tx.risk_decision = risk["combined_score"], risk["decision"]


@bp.route("/freeze/<token>", methods=["GET", "POST"])
def freeze(token):
    digest = hashlib.sha256(token.encode()).hexdigest()
    ev = SecurityEvent.query.filter_by(freeze_token_hash=digest).first()
    if not ev or ev.freeze_expires_at < utcnow():
        return "This link is invalid, used or expired.", 404
    if request.method == "GET":  # email scanners open links, so freezing needs a click
        return '<form method="post"><button>Freeze my account</button></form>'
    user = db.session.get(User, ev.user_id)
    user.status, user.hold_reason, user.hold_since = "HELD", "Frozen by customer", utcnow()
    Session.query.filter_by(user_id=user.id).update({"revoked": True})
    ev.freeze_token_hash = None  # single use
    audit("account.frozen_by_link", user.id)
    db.session.commit()
    return "Your account is frozen. Contact the bank to restore it."
