"""Passkey & Biometric authentication via WebAuthn (Windows Hello, Touch ID, Face ID, Security Keys).

Never collects or stores biometric images, fingerprints, or face templates on the server.
Only public-key credentials and sign counters are stored.
"""
import json
import uuid
from datetime import timedelta

from flask import current_app

from .audit import audit
from .errors import AuthError, BankError, NotFound
from .extensions import db
from .models import Session, User, WebAuthnChallenge, WebAuthnCredential, utcnow
from .notifications import notify


def _lib():
    try:
        import webauthn
        from webauthn.helpers import base64url_to_bytes
        from webauthn.helpers.structs import (
            AuthenticatorAttachment,
            AuthenticatorSelectionCriteria,
            PublicKeyCredentialDescriptor,
            ResidentKeyRequirement,
            UserVerificationRequirement,
        )
    except ImportError:
        raise BankError("WebAuthn support is unavailable on this server", "webauthn_unavailable", 503)
    return webauthn, base64url_to_bytes, (
        AuthenticatorAttachment,
        AuthenticatorSelectionCriteria,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )


def _store(user_id, purpose, challenge: bytes) -> str:
    if user_id is not None:
        WebAuthnChallenge.query.filter_by(user_id=user_id, purpose=purpose).delete()
    cid = str(uuid.uuid4())
    db.session.add(WebAuthnChallenge(
        id=cid,
        user_id=user_id,
        purpose=purpose,
        challenge=challenge,
        expires_at=utcnow() + timedelta(minutes=2),
    ))
    return cid


def _take(user, purpose, challenge_id=None) -> tuple[bytes, int | None]:
    if challenge_id:
        row = db.session.get(WebAuthnChallenge, challenge_id)
    elif user is not None:
        row = WebAuthnChallenge.query.filter_by(user_id=user.id, purpose=purpose).first()
    else:
        row = None
    if row is None or row.purpose != purpose or row.expires_at < utcnow():
        raise AuthError("no pending biometric/passkey challenge; please try again", "webauthn_no_challenge")
    if user is not None and row.user_id is not None and row.user_id != user.id:
        raise AuthError("passkey challenge does not match this account", "webauthn_no_challenge")
    value, uid = row.challenge, row.user_id
    db.session.delete(row)
    return value, uid


def registration_options(user):
    wa, _, (_, Selection, Descriptor, ResidentKey, UV) = _lib()
    existing = WebAuthnCredential.query.filter_by(user_id=user.id).all()
    opts = wa.generate_registration_options(
        rp_id=current_app.config["WEBAUTHN_RP_ID"],
        rp_name=current_app.config["WEBAUTHN_RP_NAME"],
        user_name=user.username,
        user_id=str(user.id).encode(),
        user_display_name=user.full_name,
        authenticator_selection=Selection(
            resident_key=ResidentKey.PREFERRED,
            user_verification=UV.REQUIRED,
        ),
        exclude_credentials=[Descriptor(id=c.credential_id) for c in existing],
    )
    _store(user.id, "register", opts.challenge)
    db.session.commit()
    return json.loads(wa.options_to_json(opts))


def registration_verify(user, credential, label):
    wa, _, _ = _lib()
    challenge, _ = _take(user, "register")
    cfg = current_app.config
    try:
        v = wa.verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=cfg["WEBAUTHN_RP_ID"],
            expected_origin=cfg["WEBAUTHN_ORIGIN"],
            require_user_verification=True,
        )
    except Exception:
        audit("webauthn.enroll_failed", user.id)
        db.session.commit()
        raise AuthError("passkey enrollment could not be verified", "webauthn_failed")
    cred = WebAuthnCredential(
        user_id=user.id,
        credential_id=v.credential_id,
        public_key=v.credential_public_key,
        sign_count=v.sign_count,
        label=label,
    )
    db.session.add(cred)
    audit("webauthn.enrolled", user.id, label=label)
    notify(user, "security", "Passkey Added", f"A new passkey '{label}' was registered on your profile.")
    db.session.commit()
    return cred


def authentication_options(user, purpose="unlock"):
    wa, _, (_, _, Descriptor, _, UV) = _lib()
    creds = WebAuthnCredential.query.filter_by(user_id=user.id).all()
    if not creds:
        raise NotFound("no passkey or biometric is enrolled for this account", "no_biometric")
    opts = wa.generate_authentication_options(
        rp_id=current_app.config["WEBAUTHN_RP_ID"],
        allow_credentials=[Descriptor(id=c.credential_id) for c in creds],
        user_verification=UV.REQUIRED,
    )
    cid = _store(user.id, purpose, opts.challenge)
    db.session.commit()
    out = json.loads(wa.options_to_json(opts))
    out["challenge_id"] = cid
    return out


def login_options(username: str | None = None):
    """Generate WebAuthn authentication options for login (by username or discoverable passkey)."""
    wa, _, (_, _, Descriptor, _, UV) = _lib()
    user = None
    allow = None
    if username:
        user = User.query.filter_by(username=username.strip().lower()).first()
        if not user:
            raise NotFound("no account found for that username", "user_not_found")
        creds = WebAuthnCredential.query.filter_by(user_id=user.id).all()
        if not creds:
            raise NotFound("no passkey is enrolled for this account; sign in with password instead", "no_biometric")
        allow = [Descriptor(id=c.credential_id) for c in creds]

    opts = wa.generate_authentication_options(
        rp_id=current_app.config["WEBAUTHN_RP_ID"],
        allow_credentials=allow,
        user_verification=UV.REQUIRED,
    )
    cid = _store(user.id if user else None, "login", opts.challenge)
    db.session.commit()
    out = json.loads(wa.options_to_json(opts))
    out["challenge_id"] = cid
    return out


def verify_assertion(credential, purpose: str, user=None, challenge_id=None) -> User:
    wa, b64_to_bytes, _ = _lib()
    challenge, uid = _take(user, purpose, challenge_id=challenge_id)
    cfg = current_app.config
    try:
        cred_id = b64_to_bytes(credential["id"])
        q = WebAuthnCredential.query.filter_by(credential_id=cred_id)
        if user is not None:
            q = q.filter_by(user_id=user.id)
        elif uid is not None:
            q = q.filter_by(user_id=uid)
        stored = q.first()
        if stored is None:
            raise ValueError("unknown credential")
        owner = db.session.get(User, stored.user_id)
        if owner is None or not owner.is_active:
            raise ValueError("inactive account")
        v = wa.verify_authentication_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=cfg["WEBAUTHN_RP_ID"],
            expected_origin=cfg["WEBAUTHN_ORIGIN"],
            credential_public_key=stored.public_key,
            credential_current_sign_count=stored.sign_count,
            require_user_verification=True,
        )
    except Exception:
        if user:
            audit(f"webauthn.{purpose}_failed", user.id)
            db.session.commit()
        raise AuthError("biometric / passkey verification failed", "webauthn_failed")

    stored.sign_count = v.new_sign_count
    audit(f"webauthn.{purpose}_ok", owner.id, credential_id=stored.id)
    db.session.commit()
    return owner


def authentication_verify(user, credential):
    verify_assertion(credential, "unlock", user=user)
    unlock_account(user, method="webauthn")


def unlock_account(user, method, actor_id=None, reason=None):
    user.status, user.hold_reason, user.hold_since, user.otp_failures = "ACTIVE", None, None, 0
    Session.query.filter_by(user_id=user.id, scope="unlock").update({"revoked": True})
    audit("account.unlocked", actor_id or user.id, user_id=user.id, method=method, reason=reason)
    notify(user, "security", "Account Unlocked", "Your account security hold has been lifted.", send_email=True)
    db.session.commit()
