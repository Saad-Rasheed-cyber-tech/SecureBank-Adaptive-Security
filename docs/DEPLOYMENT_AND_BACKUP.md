# Deployment, Operations, Backup & Recovery Guide

## 1. Architecture Overview

- **Application**: Python 3.12+ / Flask (`run.py`, `app/`)
- **Database**: PostgreSQL 16 (production) / SQLite (local single-thread development only)
- **Cryptography**:
  - Passwords: Argon2id (`argon2-cffi`)
  - Post-Quantum Key Encapsulation: ML-KEM-768 (FIPS 203) + X25519 Hybrid + HKDF-SHA256 + AES-256-GCM
  - Post-Quantum Digital Signatures: ML-DSA-65 (FIPS 204)
  - OTP Storage: HMAC-SHA256
  - Passkeys / Biometrics: FIDO2 / WebAuthn (`webauthn`)
- **Fraud & Phishing Protection**: Hybrid rule + `IsolationForest` behavioral engine (`app/fraud.py`) and offline URL/SMS/QR analyzer (`app/phishing.py`)

---

## 2. Environment Configuration & Secret Management

Never commit `.env` or production keys to source control. In production, inject secrets via your orchestrator's secret store (Docker Secrets, HashiCorp Vault, AWS Secrets Manager, or Azure Key Vault):

```env
APP_ENV=production
DATABASE_URL=postgresql+psycopg://qs_user:STRONG_DB_PASSWORD@db:5432/quantumshield
SECRET_KEY=<64+ random bytes hex/urlsafe>
KEK_SECRET=<64+ random bytes separate from SECRET_KEY>
COOKIE_SECURE=true
ALLOW_TEST_DEPOSITS=false
OTP_DELIVERY=smtp
OTP_TTL_SECONDS=15
MFA_ON_LOGIN=true
CORS_ALLOWED_ORIGINS=https://banking.yourdomain.com
WEBAUTHN_RP_ID=banking.yourdomain.com
WEBAUTHN_ORIGIN=https://banking.yourdomain.com
SMTP_HOST=smtp.yourprovider.com
SMTP_PORT=587
SMTP_USER=no-reply@yourdomain.com
SMTP_PASSWORD=<smtp app secret>
SMTP_FROM=QuantumShield Bank <no-reply@yourdomain.com>
```

> **Note on OTP Delivery:** `OTP_DELIVERY=dev_inbox` is strictly for local development simulation. Production deployments MUST configure `smtp` or `sms`.

---

## 3. Production Deployment (Docker + TLS Reverse Proxy)

1. Start PostgreSQL and the Gunicorn API container:
   ```powershell
   docker compose --profile api up -d --build
   ```
2. Place an HTTPS reverse proxy (Nginx, Caddy, or cloud ALB) in front of port `5000` with TLS 1.2/1.3 certificates, forwarding `X-Forwarded-For` and `X-Forwarded-Proto`.
3. Create the initial administrator via CLI:
   ```powershell
   docker compose exec api flask --app run create-admin admin@yourdomain.com --username admin --role admin
   ```
4. Verify health endpoint:
   ```powershell
   curl https://banking.yourdomain.com/api/v1/health
   ```

---

## 4. Database Backup & Recovery Procedures

### Automated Encrypted PostgreSQL Backups
1. Perform consistent logical backups using `pg_dump` in custom compressed format:
   ```bash
   pg_dump -Fc -U qs_user -h localhost quantumshield > backup_$(date +%Y%m%d_%H%M%S).dump
   ```
2. Encrypt backups before off-site / immutable object storage upload (e.g. GPG/AES-256 or KMS-managed bucket encryption with Object Lock).
3. Retain daily backups for 30 days and monthly snapshots for regulatory retention windows.

### Recovery & Integrity Verification
1. Restore to a clean PostgreSQL instance:
   ```bash
   pg_restore -d quantumshield --clean --if-exists backup_YYYYMMDD_HHMMSS.dump
   ```
2. After restoration, verify financial and audit integrity immediately via Staff Operations:
   - `GET /api/v1/admin/reconcile` (must return `"ok": true`)
   - `GET /api/v1/admin/audit/verify` (must return `"ok": true`)

---

## 5. Monitoring, Logging & Regulatory Notice

- **Structured Application Logs**: All unhandled exceptions and startup warnings are emitted to stderr/stdout without exposing OTPs, passwords, or private keys.
- **Database Integrity**: `LedgerEntry` and `AuditLog` rows enforce immutability at the ORM layer and `Account` balances enforce `CHECK (balance_minor >= 0 OR is_system)` at the database layer.
- **Compliance Notice**: Operating a live commercial bank requires central bank licensing, PCI-DSS / ISO 27001 certification, independent penetration testing, and HSM key custody validation. This software provides a commercial-grade technical foundation and must undergo independent security & regulatory audits before live financial launch.


## Production security release gate (must be completed before public launch)

The application now fails startup when `APP_ENV=production` and any of these are unsafe:

- `SECRET_KEY` and `KEK_SECRET` are independently generated secrets (each at least 32 characters). Never reuse either key.
- `COOKIE_SECURE=true`, `PUBLIC_BASE_URL` and `WEBAUTHN_ORIGIN` use HTTPS, and the WebAuthn RP ID matches the production hostname.
- `OTP_DELIVERY` is a real configured provider (`smtp` or `sms`); the development inbox is forbidden.
- `ALLOW_TEST_DEPOSITS=false` and `ALLOW_HEURISTIC_SCAN_FALLBACK=false`.
- `REDIS_URL` points to a protected Redis service. Rate limits are shared across workers; if Redis fails in production, requests fail closed rather than silently using per-process counters.
- CORS contains only exact trusted HTTPS origins. Configure `TRUSTED_PROXY_COUNT` only for the actual trusted reverse-proxy chain.

Do not expose the development server or use demo accounts on the public internet. Terminate TLS at a maintained reverse proxy/load balancer, restrict database and Redis network access, enable encrypted backups, test restore procedures, rotate secrets through a secrets manager, and monitor security/audit events.

These safeguards are not a certification or proof of production readiness. Before handling real money or customer data, complete the full automated test suite, dependency and container scanning, independent penetration test, privacy/legal review, incident-response rehearsal, and a formal banking/compliance assessment. SIM-swap detection and hardware/device integrity signals remain dependent on real carrier and native-device attestation integrations; local simulation is not carrier-grade protection.
