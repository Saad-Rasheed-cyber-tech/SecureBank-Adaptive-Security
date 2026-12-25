# Security service map

The existing production-oriented security services remain in `app/` to preserve the
original application structure and frontend. Their responsibilities are:

- `app/security.py`: password policy, sessions, CSRF, device fingerprint hints,
  rate limits, authentication and role checks.
- `app/webauthn_service.py`: WebAuthn/FIDO2 challenge and assertion verification.
- `app/sim_guard.py`: simulated telco SIM-change signal, 48-hour cooling period,
  transfer cap and one-use customer freeze link.
- `app/pqc.py` and `app/kms.py`: ML-KEM-768, ML-DSA-65, X25519, HKDF and AES-GCM.
- `app/audit.py`: append-only SHA-256 hash chain and integrity verification.

Important: the SIM-change feed and browser device fingerprint are demonstration
signals, not carrier-grade or hardware attestation. Production deployment must
integrate a verified telco/identity provider and native device attestation.
