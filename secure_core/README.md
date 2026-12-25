# Secure core (standalone)

    pip install pqcrypto cryptography
    cd secure_core
    python main.py

| File | Contents |
|---|---|
| pqc_security.py | ML-KEM-768 and ML-DSA-65, AES-GCM session messages, classical fallback |
| risk_engine.py | Device cooldown, top-up and bill rules, drain rule, device checks |
| threat_scanner.py | Link analysis and signed payment QR codes |
| banking_service.py | request_transaction, transfer_money, mobile_topup, pay_bill |
| main.py | Sample client and attack scenarios |

## Choices made
- The cooldown limit is the total of transfers and top-ups, so splitting a payment does not pass it.
- A saved or paid recipient is trusted only after 24 hours.
- QR codes use HMAC-SHA256 because an ML-DSA signature is too large for a QR code.

## Before real use
- State is in memory. Use a database with transactions.
- Screen-share, root and behaviour values come from the client and can be faked. Add device attestation.
- `register_user` and `save_payee` need identity checks and their own signed authorisation.
- This is separate from the web app in the parent folder, which still uses one-time codes.
