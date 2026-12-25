"""Post-quantum and hybrid cryptography, built only from maintained libraries.

ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204) come from `pqcrypto`;
X25519, HKDF-SHA256, and AES-256-GCM come from `cryptography`.
No cryptographic algorithm is implemented by hand.
"""
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768 as kem
from pqcrypto.sign import ml_dsa_65 as dsa

SIGNATURE_SIZE = dsa.SIGNATURE_SIZE
PUBLIC_KEY_SIZE = dsa.PUBLIC_KEY_SIZE
KEM_PUBLIC_KEY_SIZE = kem.PUBLIC_KEY_SIZE
KEM_CIPHERTEXT_SIZE = kem.CIPHERTEXT_SIZE
TX_PREFIX = b"QS-TX-v1|"          # domain separation for transaction signatures
REG_PREFIX = b"QS-DEVICE-REG-v1|"  # domain separation for device-registration proofs
HYBRID_INFO = b"QS-HYBRID-v1|X25519+ML-KEM-768|"


def algorithm_support() -> dict:
    """Validate and report supported standardized PQC and hybrid algorithms."""
    return {
        "kem": {"algorithm": "ML-KEM-768", "standard": "FIPS 203", "supported": True,
                "public_key_bytes": kem.PUBLIC_KEY_SIZE, "ciphertext_bytes": kem.CIPHERTEXT_SIZE},
        "signature": {"algorithm": "ML-DSA-65", "standard": "FIPS 204", "supported": True,
                      "public_key_bytes": dsa.PUBLIC_KEY_SIZE, "signature_bytes": dsa.SIGNATURE_SIZE},
        "hybrid_kem": {"algorithm": "X25519+ML-KEM-768", "kdf": "HKDF-SHA256", "supported": True},
        "symmetric": {"algorithm": "AES-256-GCM", "key_bits": 256, "supported": True},
    }


def _by_size(pair, public_size):
    a, b = pair
    return (bytes(a), bytes(b)) if len(bytes(a)) == public_size else (bytes(b), bytes(a))


# ---------------------------------------------------------------- signatures (ML-DSA-65)
def generate_signing_keypair():
    """Returns (public_key, secret_key) as bytes. The secret key must remain protected."""
    return _by_size(dsa.keygen(), dsa.PUBLIC_KEY_SIZE)


def sign(secret_key: bytes, message: bytes) -> bytes:
    if not isinstance(secret_key, (bytes, bytearray)) or not secret_key:
        raise ValueError("invalid ML-DSA-65 secret key")
    return bytes(dsa.SecretKey(bytes(secret_key)).sign(message))


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        if not public_key or not signature or len(public_key) != dsa.PUBLIC_KEY_SIZE:
            return False
        dsa.PublicKey(bytes(public_key)).verify(message, bytes(signature))
        return True
    except Exception:
        return False


def key_id(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:32]


def canonical_payload(tx) -> bytes:
    """Deterministic bytes signed for transaction authorization. Built from the stored database row."""
    from .ledger import fmt_minor
    body = {
        "v": 1,
        "tx_id": tx.id,
        "from": tx.from_account.account_number,
        "to": tx.to_account.account_number,
        "amount": fmt_minor(tx.amount_minor),
        "currency": tx.currency,
        "nonce": tx.nonce,
        "expires_at": tx.expires_at.replace(microsecond=0).isoformat(),
    }
    return TX_PREFIX + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def registration_message(user_id: int, device_name: str) -> bytes:
    return REG_PREFIX + f"{user_id}|{device_name}".encode()


# ------------------------------------------------- hybrid key establishment (X25519 + ML-KEM-768)
def generate_hybrid_keypair():
    """Receiver's long-term keys. Returns dict of bytes; keep the two secret values private."""
    x_priv = X25519PrivateKey.generate()
    x_pub = x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    x_sec = x_priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
    k_pub, k_sec = _by_size(kem.keygen(), kem.PUBLIC_KEY_SIZE)
    return {"x_pub": x_pub, "x_sec": x_sec, "kem_pub": k_pub, "kem_sec": k_sec}


def _derive(ss_x, ss_kem, eph_pub, kem_ct, recv_x_pub, recv_kem_pub):
    info = HYBRID_INFO + eph_pub + kem_ct + recv_x_pub + recv_kem_pub
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ss_x + ss_kem)


def hybrid_encapsulate(recv_x_pub: bytes, recv_kem_pub: bytes):
    """Sender side. Returns (eph_pub, kem_ciphertext, 32-byte key)."""
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(recv_x_pub))
    first, second = kem.encaps(recv_kem_pub)
    kem_ct, ss_kem = (first, second) if len(first) == kem.CIPHERTEXT_SIZE else (second, first)
    kem_ct, ss_kem = bytes(kem_ct), bytes(ss_kem)
    return eph_pub, kem_ct, _derive(ss_x, ss_kem, eph_pub, kem_ct, recv_x_pub, recv_kem_pub)


def hybrid_decapsulate(keys: dict, eph_pub: bytes, kem_ct: bytes) -> bytes:
    """Receiver side. Returns the same 32-byte key."""
    x_priv = X25519PrivateKey.from_private_bytes(keys["x_sec"])
    ss_x = x_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    ss_kem = bytes(kem.decaps(keys["kem_sec"], kem_ct))
    return _derive(ss_x, ss_kem, eph_pub, kem_ct, keys["x_pub"], keys["kem_pub"])


# ---------------------------------------------------------------- AES-256-GCM
def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 28:
        raise ValueError("ciphertext too short")
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
