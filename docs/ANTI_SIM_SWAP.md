# Anti SIM-swap design

The telco check is simulated: `flask --app run sim-check <username> <sim-number>`.
Run it twice with different numbers to simulate a swap.

## Tables (PostgreSQL syntax; SQLAlchemy creates them for SQLite too)

`users` and `trusted_devices` are unchanged, so existing databases need no migration.
Hardware public keys are already stored in `webauthn_credentials`.

```sql
CREATE TABLE sim_state (
  user_id INTEGER PRIMARY KEY REFERENCES users(id),
  sim_iccid_hash VARCHAR(64),
  last_sim_swap_at TIMESTAMP,
  cooling_until TIMESTAMP
);
CREATE TABLE security_events (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  event_type VARCHAR(32) NOT NULL,
  freeze_token_hash VARCHAR(64) UNIQUE,
  freeze_expires_at TIMESTAMP,
  created_at TIMESTAMP NOT NULL
);
```

## Limits

- No real telco connection and no push notifications (in-app alert and email only).
- No authenticator-app (TOTP) codes; passkeys are used instead.
- A user with no passkey cannot sign in for 48 hours after a SIM change.
- `device_fingerprint` can be copied. Only the passkey proves the device.
