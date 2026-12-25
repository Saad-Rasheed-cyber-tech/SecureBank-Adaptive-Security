"""Modular Post-Quantum Key Management Service (KMS) abstraction.

Wraps long-term ML-DSA-65 and hybrid X25519+ML-KEM-768 private keys with AES-256-GCM
using an HKDF-SHA256-derived Key Encryption Key (KEK), supports key versioning & rotation,
and provides hybrid envelope encryption for sensitive data at rest.
"""
import json
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import current_app

from . import pqc
from .audit import audit
from .errors import BankError
from .extensions import db
from .models import CryptoKey, utcnow

PURPOSE_SIGN = "tx_signing_mldsa65"
PURPOSE_HYBRID = "hybrid_envelope_x25519_mlkem768"


def _kek() -> bytes:
    # Key-encryption material must be independent from Flask session/signing secrets.
    raw = (current_app.config.get("KEK_SECRET") or "").encode()
    if not raw:
        raise BankError("cryptographic key wrapping material is unavailable", "kms_unavailable", 500)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"quantumshield-kms-salt-v1",
        info=b"QS-KMS-KEK-v1",
    ).derive(raw)


def _aad(purpose: str, user_id: int | None, version: int) -> bytes:
    return f"QS-KEY|{purpose}|uid={user_id or 0}|v={version}".encode()


def _next_version(purpose: str, user_id: int | None) -> int:
    latest = (CryptoKey.query.filter_by(purpose=purpose, user_id=user_id)
              .order_by(CryptoKey.version.desc()).first())
    return (latest.version + 1) if latest else 1


def ensure_signing_key(user_id: int | None = None) -> CryptoKey:
    key = CryptoKey.query.filter_by(purpose=PURPOSE_SIGN, user_id=user_id, status="active").first()
    if key:
        return key
    ver = _next_version(PURPOSE_SIGN, user_id)
    pub, sec = pqc.generate_signing_keypair()
    wrapped = pqc.encrypt(_kek(), sec, aad=_aad(PURPOSE_SIGN, user_id, ver))
    key = CryptoKey(
        user_id=user_id,
        purpose=PURPOSE_SIGN,
        version=ver,
        algorithm="ML-DSA-65",
        public_key=pub,
        encrypted_private_key=wrapped,
        status="active",
    )
    db.session.add(key)
    db.session.flush()
    return key


def ensure_hybrid_key(user_id: int | None = None) -> CryptoKey:
    key = CryptoKey.query.filter_by(purpose=PURPOSE_HYBRID, user_id=user_id, status="active").first()
    if key:
        return key
    ver = _next_version(PURPOSE_HYBRID, user_id)
    pair = pqc.generate_hybrid_keypair()
    secret_bundle = json.dumps({
        "x_sec": pair["x_sec"].hex(),
        "kem_sec": pair["kem_sec"].hex(),
    }).encode()
    wrapped = pqc.encrypt(_kek(), secret_bundle, aad=_aad(PURPOSE_HYBRID, user_id, ver))
    key = CryptoKey(
        user_id=user_id,
        purpose=PURPOSE_HYBRID,
        version=ver,
        algorithm="X25519+ML-KEM-768+AES-256-GCM",
        public_key=pair["kem_pub"],
        secondary_public_key=pair["x_pub"],
        encrypted_private_key=wrapped,
        status="active",
    )
    db.session.add(key)
    db.session.flush()
    return key


def sign_with_managed_key(payload: bytes, user_id: int | None = None) -> tuple[bytes, int]:
    """Unwrap active ML-DSA-65 key, sign payload, verify integrity, and return (signature, version)."""
    key = ensure_signing_key(user_id)
    try:
        sec = pqc.decrypt(_kek(), key.encrypted_private_key, aad=_aad(PURPOSE_SIGN, user_id, key.version))
        sig = pqc.sign(sec, payload)
        if not pqc.verify(key.public_key, payload, sig):
            raise RuntimeError("self-verification failed")
        return sig, key.version
    except Exception:
        raise BankError("transaction cryptographic authorization failed", "crypto_error", 500)


def verify_managed_signature(payload: bytes, signature: bytes, version: int, user_id: int | None = None) -> bool:
    key = CryptoKey.query.filter_by(purpose=PURPOSE_SIGN, user_id=user_id, version=version).first()
    if not key or key.status == "revoked":
        return False
    return pqc.verify(key.public_key, payload, signature)


def encrypt_envelope(plaintext: bytes, aad: bytes = b"", user_id: int | None = None) -> bytes:
    """Hybrid X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM envelope encryption."""
    key = ensure_hybrid_key(user_id)
    eph_pub, kem_ct, sym_key = pqc.hybrid_encapsulate(key.secondary_public_key, key.public_key)
    blob = pqc.encrypt(sym_key, plaintext, aad=aad)
    return struct.pack(">I", key.version) + struct.pack(">H", len(eph_pub)) + eph_pub + struct.pack(">H", len(kem_ct)) + kem_ct + blob


def decrypt_envelope(envelope: bytes, aad: bytes = b"", user_id: int | None = None) -> bytes:
    if len(envelope) < 12:
        raise BankError("malformed encrypted envelope", "crypto_error", 400)
    ver = struct.unpack(">I", envelope[:4])[0]
    pos = 4
    eph_len = struct.unpack(">H", envelope[pos:pos + 2])[0]
    pos += 2
    eph_pub = envelope[pos:pos + eph_len]
    pos += eph_len
    ct_len = struct.unpack(">H", envelope[pos:pos + 2])[0]
    pos += 2
    kem_ct = envelope[pos:pos + ct_len]
    pos += ct_len
    blob = envelope[pos:]

    key = CryptoKey.query.filter_by(purpose=PURPOSE_HYBRID, user_id=user_id, version=ver).first()
    if not key or key.status == "revoked":
        raise BankError("cryptographic key version unavailable", "crypto_error", 400)
    raw = pqc.decrypt(_kek(), key.encrypted_private_key, aad=_aad(PURPOSE_HYBRID, user_id, key.version))
    secrets_map = json.loads(raw.decode())
    keys_dict = {
        "x_pub": key.secondary_public_key,
        "x_sec": bytes.fromhex(secrets_map["x_sec"]),
        "kem_pub": key.public_key,
        "kem_sec": bytes.fromhex(secrets_map["kem_sec"]),
    }
    sym_key = pqc.hybrid_decapsulate(keys_dict, eph_pub, kem_ct)
    return pqc.decrypt(sym_key, blob, aad=aad)


def rotate_keys(actor_user_id: int, target_user_id: int | None = None) -> dict:
    """Rotate active signing and hybrid KEM keys to new versions while preserving old public keys for verification."""
    now = utcnow()
    for purpose in (PURPOSE_SIGN, PURPOSE_HYBRID):
        active = CryptoKey.query.filter_by(purpose=purpose, user_id=target_user_id, status="active").all()
        for k in active:
            k.status = "rotated"
            k.rotated_at = now
    new_sign = ensure_signing_key(target_user_id)
    new_hyb = ensure_hybrid_key(target_user_id)
    audit("kms.keys_rotated", actor_user_id, target_user_id=target_user_id,
          signing_version=new_sign.version, hybrid_version=new_hyb.version)
    db.session.commit()
    return {
        "signing_version": new_sign.version,
        "hybrid_version": new_hyb.version,
        "rotated_at": now.isoformat(),
    }
