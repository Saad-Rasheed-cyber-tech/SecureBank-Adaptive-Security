"""ML-KEM-768 key exchange and ML-DSA-65 signatures.

Uses `pqcrypto` when its native code loads. Otherwise falls back to X25519 / Ed25519 from
`cryptography`: still real, secure signatures, but NOT quantum-resistant. Check IS_POST_QUANTUM.
Set PQC_FORCE_FALLBACK=1 to try the fallback path.
"""
from __future__ import annotations

import hashlib
import json
import os
import warnings
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    if os.environ.get("PQC_FORCE_FALLBACK") == "1":
        raise ImportError("fallback forced")
    from pqcrypto.kem import ml_kem_768 as _kem
    from pqcrypto.sign import ml_dsa_65 as _dsa
    IS_POST_QUANTUM = True
except (ImportError, OSError) as exc:
    IS_POST_QUANTUM = False
    warnings.warn(f"Post-quantum library unavailable ({exc}); using classical X25519/Ed25519.", RuntimeWarning)

SIGNATURE_ALGORITHM = "ML-DSA-65" if IS_POST_QUANTUM else "Ed25519 (classical fallback)"
KEM_ALGORITHM = "ML-KEM-768" if IS_POST_QUANTUM else "X25519 (classical fallback)"

_RAW = serialization.Encoding.Raw
_PUB = serialization.PublicFormat.Raw


def _raw_private(key: Any) -> bytes:
    return key.private_bytes(_RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def _ordered(pair: tuple, first_size: int) -> tuple[bytes, bytes]:
    """pqcrypto versions differ in tuple order, so order by the known size."""
    a, b = bytes(pair[0]), bytes(pair[1])
    return (a, b) if len(a) == first_size else (b, a)


# ----------------------------------------------------------------- signatures
def generate_signing_keypair() -> tuple[bytes, bytes]:
    """Returns (public_key, secret_key)."""
    if IS_POST_QUANTUM:
        return _ordered(_dsa.keygen(), _dsa.PUBLIC_KEY_SIZE)
    key = Ed25519PrivateKey.generate()
    return key.public_key().public_bytes(_RAW, _PUB), _raw_private(key)


def sign(secret_key: bytes, message: bytes) -> bytes:
    if IS_POST_QUANTUM:
        return bytes(_dsa.SecretKey(secret_key).sign(message))
    return Ed25519PrivateKey.from_private_bytes(secret_key).sign(message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        if IS_POST_QUANTUM:
            _dsa.PublicKey(public_key).verify(message, signature)
        else:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except Exception:  # any verification problem means "not valid"
        return False


# ----------------------------------------------------------------- key exchange
def generate_kem_keypair() -> tuple[bytes, bytes]:
    if IS_POST_QUANTUM:
        return _ordered(_kem.keygen(), _kem.PUBLIC_KEY_SIZE)
    key = X25519PrivateKey.generate()
    return key.public_key().public_bytes(_RAW, _PUB), _raw_private(key)


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Client side: returns (ciphertext, shared_secret)."""
    if IS_POST_QUANTUM:
        return _ordered(_kem.encaps(public_key), _kem.CIPHERTEXT_SIZE)
    eph = X25519PrivateKey.generate()
    return eph.public_key().public_bytes(_RAW, _PUB), eph.exchange(X25519PublicKey.from_public_bytes(public_key))


def decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Server side."""
    if IS_POST_QUANTUM:
        return bytes(_kem.decaps(secret_key, ciphertext))
    return X25519PrivateKey.from_private_bytes(secret_key).exchange(X25519PublicKey.from_public_bytes(ciphertext))


# ----------------------------------------------------------------- session encryption
def canonical_json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def session_key(shared_secret: bytes, transcript: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"securebank-session-v1|" + transcript).derive(shared_secret)


def seal(key: bytes, data: dict[str, Any], aad: str) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, canonical_json(data), aad.encode())


def open_sealed(key: bytes, blob: bytes, aad: str) -> dict[str, Any]:
    return json.loads(AESGCM(key).decrypt(blob[:12], blob[12:], aad.encode()))
