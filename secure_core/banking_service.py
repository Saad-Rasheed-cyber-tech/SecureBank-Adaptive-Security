"""Server side: /request-transaction and /execute-transaction as plain functions.

No SMS codes: each payment is authorised by the user's signature over a one-time payload.
State is in memory and one lock makes check-and-execute atomic.
"""
from __future__ import annotations

import json
import re
import secrets
import threading
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

import pqc_security as pqc
from risk_engine import Clock, DeviceContext, Rejected, TransactionRiskEngine
from threat_scanner import ThreatScanner

SIGNATURE_WINDOW_SECONDS = 60
ACTIONS = ("transfer", "mobile_topup", "pay_bill")


@dataclass
class User:
    public_key: bytes
    balance: Decimal


@dataclass
class Session:
    user_id: str
    device_fingerprint: str
    key: bytes
    expires_at: float


@dataclass
class Pending:
    payload: bytes
    fields: dict[str, Any]
    issued_at: float
    used: bool = False


def session_binding(user_id: str, device_fingerprint: str, ciphertext: bytes) -> bytes:
    """What the client signs to open a session, proving it holds the user's key."""
    return pqc.canonical_json({"purpose": "open_session", "user_id": user_id,
                               "device_fingerprint": device_fingerprint,
                               "ciphertext_sha256": pqc.sha256_hex(ciphertext)})


class BankingService:
    def __init__(self, clock: Clock | None = None) -> None:
        self.clock = clock or Clock()
        self.risk = TransactionRiskEngine(self.clock)
        self.users: dict[str, User] = {}
        self.sessions: dict[str, Session] = {}
        self.pending: dict[str, Pending] = {}
        self.ledger: list[dict[str, Any]] = []
        self.scanner = ThreatScanner(secrets.token_bytes(32), merchants={"M-1001"})
        self.identity_public, self._identity_secret = pqc.generate_signing_keypair()
        self._kem_public, self._kem_secret = pqc.generate_kem_keypair()
        self._lock = threading.RLock()

    # ------------------------------------------------------------- registration and session
    def register_user(self, user_id: str, public_key: bytes, device_fingerprint: str, balance: str,
                      device_first_seen: float | None = None) -> None:
        """The client generates the keypair; only the public key ever reaches the server."""
        with self._lock:
            if user_id in self.users:
                raise Rejected("USER_EXISTS", "Already registered.")
            self.users[user_id] = User(public_key, Decimal(balance))
            self.risk.register_device(user_id, device_fingerprint, device_first_seen)

    def server_hello(self) -> tuple[bytes, bytes]:
        """KEM public key, signed so the client can detect an impostor (it pins identity_public)."""
        return self._kem_public, pqc.sign(self._identity_secret, self._kem_public)

    def open_session(self, user_id: str, ciphertext: bytes, device_fingerprint: str, signature: bytes) -> str:
        with self._lock:
            user = self.users.get(user_id)
            binding = session_binding(user_id, device_fingerprint, ciphertext)
            if not user or not pqc.verify(user.public_key, binding, signature):
                raise Rejected("AUTH_FAILED", "Could not authenticate.")
            self.risk.register_device(user_id, device_fingerprint)  # a new device starts its cooldown now
            session_id = secrets.token_urlsafe(16)
            key = pqc.session_key(pqc.decapsulate(self._kem_secret, ciphertext), binding)
            self.sessions[session_id] = Session(user_id, device_fingerprint, key, self.clock.now() + 900)
            return session_id

    def _open(self, session_id: str, blob: bytes, route: str) -> tuple[Session, dict[str, Any]]:
        session = self.sessions.get(session_id)
        if not session or session.expires_at < self.clock.now():
            raise Rejected("NO_SESSION", "Session expired.")
        try:
            return session, pqc.open_sealed(session.key, blob, f"{session_id}|{route}")
        except Exception:
            raise Rejected("BAD_ENVELOPE", "Encrypted message was altered.") from None

    # ------------------------------------------------------------- /request-transaction
    def request_transaction(self, session_id: str, blob: bytes) -> bytes:
        with self._lock:
            session, req = self._open(session_id, blob, "request")
            action, recipient, amount = req.get("action_type"), req.get("recipient_or_biller_id"), req.get("amount")
            if "qr" in req:  # QR payments: recipient and amount come only from the verified code
                try:
                    payment = self.scanner.validate_qr(str(req["qr"]))
                except ValueError as exc:
                    raise Rejected("BAD_QR", str(exc)) from None
                action, recipient, amount = "transfer", payment.merchant_id, payment.amount
            elif recipient in self.scanner.merchants:
                raise Rejected("QR_REQUIRED", "Merchants can only be paid with their signed QR code.")
            if action not in ACTIONS:
                raise Rejected("BAD_ACTION", "Unknown action.")
            if not isinstance(recipient, str) or not re.fullmatch(r"[A-Za-z0-9-]{3,34}", recipient):
                raise Rejected("BAD_RECIPIENT", "Invalid recipient or biller id.")
            if not isinstance(amount, str) or not re.fullmatch(r"\d{1,9}(\.\d{1,2})?", amount) or Decimal(amount) <= 0:
                raise Rejected("BAD_AMOUNT", "Invalid amount.")
            fields = {"user_id": session.user_id, "action_type": action, "recipient_or_biller_id": recipient,
                      "amount": f"{Decimal(amount):.2f}", "timestamp": int(self.clock.now()),
                      "nonce": secrets.token_hex(16)}
            payload = pqc.canonical_json(fields)
            self.pending[fields["nonce"]] = Pending(payload, fields, self.clock.now())
            return pqc.seal(session.key, {"payload": payload.decode(), "payload_hash": pqc.sha256_hex(payload)},
                            f"{session_id}|response")

    def check_payment_link(self, url: str) -> None:
        """Call before opening any external payment link."""
        result = self.scanner.scan_url(url)
        if result.verdict != "SAFE":
            raise Rejected("UNSAFE_LINK", "; ".join(result.reasons))

    # ------------------------------------------------------------- /execute-transaction
    def transfer_money(self, session_id: str, blob: bytes) -> dict[str, Any]:
        return self._execute("transfer", session_id, blob)

    def mobile_topup(self, session_id: str, blob: bytes) -> dict[str, Any]:
        return self._execute("mobile_topup", session_id, blob)

    def pay_bill(self, session_id: str, blob: bytes) -> dict[str, Any]:
        return self._execute("pay_bill", session_id, blob)

    def _execute(self, action: str, session_id: str, blob: bytes) -> dict[str, Any]:
        with self._lock:
            session, req = self._open(session_id, blob, "execute")
            try:
                payload = req["payload"].encode()
                signature = bytes.fromhex(req["signature"])
                nonce = str(json.loads(payload)["nonce"])
                ctx = DeviceContext(session.device_fingerprint, req["context"]["is_screen_sharing"],
                                    req["context"]["is_rooted_or_emulator"],
                                    float(req["context"]["behavioral_trust_score"]))
            except (KeyError, TypeError, ValueError, AttributeError):
                raise Rejected("BAD_REQUEST", "Missing or malformed fields.") from None

            user = self.users[session.user_id]
            # 1. signature over exactly the submitted bytes
            if not pqc.verify(user.public_key, payload, signature):
                raise Rejected("SIGNATURE_INVALID", "Signature does not match the payload.")
            pending = self.pending.get(nonce)
            if pending is None or pending.fields["user_id"] != session.user_id:
                raise Rejected("UNKNOWN_NONCE", "No such request.")
            # 2. replay
            if pending.used:
                raise Rejected("NONCE_REUSED", "This request was already used.")
            # 3. amount, recipient and everything else must equal what the server issued
            if payload != pending.payload or pending.fields["action_type"] != action:
                raise Rejected("PAYLOAD_MISMATCH", "Payload differs from the issued request.")
            pending.used = True  # one attempt only, even if a later check fails
            # 4. freshness
            if not 0 <= self.clock.now() - pending.issued_at <= SIGNATURE_WINDOW_SECONDS:
                raise Rejected("EXPIRED", "Signed request is older than 60 seconds.")

            fields = pending.fields
            recipient, amount = fields["recipient_or_biller_id"], Decimal(fields["amount"])
            self.risk.check(session.user_id, action, recipient, amount, user.balance, ctx)
            if amount > user.balance:
                raise Rejected("INSUFFICIENT_FUNDS", "Not enough balance.")
            user.balance -= amount
            self.risk.record(session.user_id, action, recipient, amount, session.device_fingerprint)
            receipt = {**fields, "status": "COMPLETED", "balance": f"{user.balance:.2f}"}
            self.ledger.append(receipt)
            return receipt
