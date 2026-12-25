# Adaptive Security: Test Scenarios

## New beneficiary

1. Sign in and add a beneficiary using the account-title lookup.
2. Complete account-title verification. The beneficiary should show `verified`.
3. Prepare the first transfer, including a small amount. The response must include `REQUIRE_ADDITIONAL_AUTH` or a stricter decision and a first-transfer reason.
4. Complete the required OTP and second proof (password or passkey). A normal-risk first transfer can complete immediately.
5. Try a high-value or balance-draining first transfer. The engine should require stronger verification and may place it in `PENDING_REVIEW` for staff review.
6. Complete a transfer to that beneficiary. A later ordinary transfer should no longer be treated as the first transfer.

## Trusted device

1. Sign in on Device A and select **Remember this trusted device**.
2. Sign in on Device B. Complete login MFA.
3. Device B receives a pending device record and remains read-only for all state-changing banking/security API operations.
4. On Device A, open **Security → Remembered Trusted Devices** and approve Device B.
5. Device B can now perform normal banking operations, subject to transaction risk checks and step-up authentication.
6. Repeat and reject the pending request. Device B must remain untrusted.
7. Revoke an approved device from another trusted device. The revoked device must lose trusted access.

## Automated checks

The project includes regression tests for first-payment step-up and new-device approval gating in `tests/test_security_upgrades.py`. Run `python -m pytest -q` in an environment where `requirements.txt` has been installed.
