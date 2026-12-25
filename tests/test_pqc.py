import pytest
from cryptography.exceptions import InvalidTag

from app import pqc


def test_signature_roundtrip_and_tamper_detection():
    pk, sk = pqc.generate_signing_keypair()
    msg = b"transfer|ACC1|ACC2|100.00"
    sig = pqc.sign(sk, msg)
    assert len(pk) == pqc.PUBLIC_KEY_SIZE and len(sig) == pqc.SIGNATURE_SIZE
    assert pqc.verify(pk, msg, sig) is True
    assert pqc.verify(pk, b"transfer|ACC1|ACC9|100.00", sig) is False
    other_pk, _ = pqc.generate_signing_keypair()
    assert pqc.verify(other_pk, msg, sig) is False
    assert pqc.verify(pk, msg, sig[:-1] + bytes([sig[-1] ^ 1])) is False
    assert pqc.verify(pk, msg, b"short") is False


def test_hybrid_key_establishment_agrees_and_binds_transcript():
    keys = pqc.generate_hybrid_keypair()
    eph, ct, sender_key = pqc.hybrid_encapsulate(keys["x_pub"], keys["kem_pub"])
    assert pqc.hybrid_decapsulate(keys, eph, ct) == sender_key and len(sender_key) == 32
    tampered = bytes([ct[0] ^ 1]) + ct[1:]
    assert pqc.hybrid_decapsulate(keys, eph, tampered) != sender_key  # ML-KEM implicit rejection
    other_eph, _, _ = pqc.hybrid_encapsulate(keys["x_pub"], keys["kem_pub"])
    assert pqc.hybrid_decapsulate(keys, other_eph, ct) != sender_key


def test_aes_gcm_detects_tampering_and_wrong_metadata():
    keys = pqc.generate_hybrid_keypair()
    eph, ct, key = pqc.hybrid_encapsulate(keys["x_pub"], keys["kem_pub"])
    blob = pqc.encrypt(key, b"secret payload", aad=b"tx-123")
    assert pqc.decrypt(key, blob, aad=b"tx-123") == b"secret payload"
    with pytest.raises(InvalidTag):
        pqc.decrypt(key, blob, aad=b"tx-999")
    with pytest.raises(InvalidTag):
        pqc.decrypt(key, blob[:-1] + bytes([blob[-1] ^ 1]), aad=b"tx-123")
    assert pqc.encrypt(key, b"x") != pqc.encrypt(key, b"x")  # fresh nonce every time
