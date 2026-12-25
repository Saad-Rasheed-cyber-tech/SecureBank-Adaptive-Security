"""Demo and self-test:  python main.py   (exits with an error if any scenario behaves wrongly)."""
from __future__ import annotations

import json
import sys
from typing import Any, Callable

import pqc_security as pqc
from banking_service import BankingService, session_binding
from risk_engine import Rejected

SAFE = {"is_screen_sharing": False, "is_rooted_or_emulator": False, "behavioral_trust_score": 0.95}
DAY = 86400


class Client:
    """What would run on the customer's device. The secret key never leaves this object."""

    def __init__(self, bank: BankingService, user_id: str, balance: str) -> None:
        self.bank, self.user_id = bank, user_id
        self.public_key, self._secret_key = pqc.generate_signing_keypair()
        old = bank.clock.now() - 30 * DAY
        bank.register_user(user_id, self.public_key, "phone-1", balance, device_first_seen=old)
        self.connect("phone-1")

    def connect(self, device: str) -> None:
        kem_public, proof = self.bank.server_hello()
        if not pqc.verify(self.bank.identity_public, kem_public, proof):
            raise RuntimeError("Server identity check failed")
        ciphertext, secret = pqc.encapsulate(kem_public)
        binding = session_binding(self.user_id, device, ciphertext)
        self.session = self.bank.open_session(self.user_id, ciphertext, device, pqc.sign(self._secret_key, binding))
        self.key = pqc.session_key(secret, binding)

    def prepare(self, action: str, recipient: str, amount: str) -> str:
        request = {"action_type": action, "recipient_or_biller_id": recipient, "amount": amount}
        reply = self.bank.request_transaction(self.session, pqc.seal(self.key, request, f"{self.session}|request"))
        data = pqc.open_sealed(self.key, reply, f"{self.session}|response")
        shown = json.loads(data["payload"])
        # never sign something other than what the user asked for
        if (shown["action_type"], shown["recipient_or_biller_id"]) != (action, recipient) \
                or float(shown["amount"]) != float(amount) or pqc.sha256_hex(data["payload"].encode()) != data["payload_hash"]:
            raise RuntimeError("Server payload does not match the request")
        return data["payload"]

    def pay_qr(self, qr: str) -> dict[str, Any]:
        reply = self.bank.request_transaction(self.session, pqc.seal(self.key, {"qr": qr}, f"{self.session}|request"))
        payload = pqc.open_sealed(self.key, reply, f"{self.session}|response")["payload"]
        return self.bank.transfer_money(self.session, self.envelope(payload))

    def envelope(self, payload: str, context: dict[str, Any] = SAFE, tamper: tuple[str, str] | None = None) -> bytes:
        signature = pqc.sign(self._secret_key, payload.encode()).hex()
        if tamper:  # attacker edits the payload after it was signed
            payload = payload.replace(*tamper)
        body = {"payload": payload, "signature": signature, "context": context}
        return pqc.seal(self.key, body, f"{self.session}|execute")

    def do(self, action: str, recipient: str, amount: str, context: dict[str, Any] = SAFE) -> dict[str, Any]:
        handler = {"transfer": self.bank.transfer_money, "mobile_topup": self.bank.mobile_topup,
                   "pay_bill": self.bank.pay_bill}[action]
        return handler(self.session, self.envelope(self.prepare(action, recipient, amount), context))


failures: list[str] = []


def allowed(name: str, call: Callable[[], Any]) -> Any:
    try:
        result = call()
        print(f"  PASS  allowed  {name}")
        return result
    except Exception as exc:
        failures.append(name)
        print(f"  FAIL  {name}: {exc}")


def blocked(name: str, code: str, call: Callable[[], Any]) -> None:
    try:
        call()
    except Rejected as exc:
        if exc.code == code:
            print(f"  PASS  blocked  {name}  [{code}]")
            return
        print(f"  FAIL  {name}: got {exc.code}, expected {code}")
    else:
        print(f"  FAIL  {name}: was allowed")
    failures.append(name)


def main() -> int:
    print(f"Signatures: {pqc.SIGNATURE_ALGORITHM} | Key exchange: {pqc.KEM_ALGORITHM}")
    if not pqc.IS_POST_QUANTUM:
        print("WARNING: classical fallback in use. NOT quantum-resistant.")
    bank = BankingService()
    ali = Client(bank, "ali", "100000.00")
    long_ago = bank.clock.now() - 10 * DAY
    bank.risk.save_payee("ali", "transfer", "SARA-001", long_ago)
    bank.risk.save_payee("ali", "pay_bill", "LESCO-111", long_ago)

    print("\nValid signed payments")
    payload = ali.prepare("transfer", "SARA-001", "2500")
    good = ali.envelope(payload)
    allowed("transfer PKR 2,500", lambda: bank.transfer_money(ali.session, good))
    allowed("mobile top-up PKR 500", lambda: ali.do("mobile_topup", "03001234567", "500"))
    allowed("saved bill PKR 25,000", lambda: ali.do("pay_bill", "LESCO-111", "25000"))

    print("\nCryptographic attacks")
    blocked("replay of the same signed transfer", "NONCE_REUSED", lambda: bank.transfer_money(ali.session, good))
    p = ali.prepare("transfer", "SARA-001", "100")
    blocked("amount changed after signing", "SIGNATURE_INVALID",
            lambda: bank.transfer_money(ali.session, ali.envelope(p, tamper=('"100.00"', '"90000.00"'))))
    changed = p.replace("SARA-001", "THIEF-99")
    blocked("changed recipient, signed again by malware", "PAYLOAD_MISMATCH",
            lambda: bank.transfer_money(ali.session, ali.envelope(changed)))
    late = ali.envelope(ali.prepare("transfer", "SARA-001", "100"))
    bank.clock.advance(61)
    blocked("signature submitted after 61 seconds", "EXPIRED", lambda: bank.transfer_money(ali.session, late))

    print("\nAnti-draining rules")
    allowed("2nd top-up to a new number", lambda: ali.do("mobile_topup", "03111111111", "500"))
    blocked("3rd top-up to new numbers within an hour", "TOPUP_VELOCITY",
            lambda: ali.do("mobile_topup", "03222222222", "500"))
    blocked("large bill to an unknown consumer number", "UNKNOWN_HIGH_BILL",
            lambda: ali.do("pay_bill", "UNKNOWN-9", "30000"))
    blocked("send most of the balance to a new person", "ACCOUNT_DRAIN",
            lambda: ali.do("transfer", "NEW-555", "65000"))
    blocked("screen sharing active", "SCREEN_SHARING",
            lambda: ali.do("transfer", "SARA-001", "100", {**SAFE, "is_screen_sharing": True}))
    blocked("rooted phone or emulator", "UNSAFE_DEVICE",
            lambda: ali.do("pay_bill", "LESCO-111", "100", {**SAFE, "is_rooted_or_emulator": True}))
    blocked("low behaviour score", "LOW_TRUST_SCORE",
            lambda: ali.do("mobile_topup", "03001234567", "100", {**SAFE, "behavioral_trust_score": 0.4}))
    ali.connect("new-laptop")
    allowed("new device: first PKR 4,000", lambda: ali.do("transfer", "SARA-001", "4000"))
    blocked("new device: splitting to pass PKR 5,000", "NEW_DEVICE_COOLDOWN",
            lambda: ali.do("transfer", "SARA-001", "2000"))
    bank.clock.advance(2 * 3600 + 1)
    ali.connect("new-laptop")
    allowed("same device after 2 hours", lambda: ali.do("transfer", "SARA-001", "6000"))

    print("\nPhishing links and QR codes")
    scan = bank.scanner.scan_url
    for url in ("http://192.168.4.20/login", "https://xn--securebnk-x2a.pk/verify",
                "https://secure-bank-rewards.xyz/otp", "https://securebank.pk@evil.example/pay"):
        result = scan(url)
        ok = result.verdict == "BLOCK"
        print(f"  {'PASS  blocked' if ok else 'FAIL'}  {url}  [{'; '.join(result.reasons[:1])}]")
        if not ok:
            failures.append(url)
    allowed("official link", lambda: None if scan("https://www.securebank.pk/pay").verdict == "SAFE" else 1 / 0)
    qr = bank.scanner.make_qr("M-1001", "750.00")
    allowed("pay a genuine merchant QR", lambda: ali.pay_qr(qr))
    blocked("QR with a changed merchant id", "BAD_QR", lambda: ali.pay_qr(qr.replace("M-1001", "M-6666")))
    blocked("QR with a changed amount", "BAD_QR", lambda: ali.pay_qr(qr.replace("750.00", "75000.00")))
    blocked("QR holding a raw web link", "BAD_QR", lambda: ali.pay_qr("http://pay-securebank.top/x"))
    blocked("paying a merchant without scanning", "QR_REQUIRED", lambda: ali.do("transfer", "M-1001", "750"))
    blocked("external phishing payment link", "UNSAFE_LINK",
            lambda: bank.check_payment_link("http://securebank-login.tk/pay"))

    print(f"\n{'ALL SCENARIOS PASSED' if not failures else f'{len(failures)} FAILED: {failures}'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
