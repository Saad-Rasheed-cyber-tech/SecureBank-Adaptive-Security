"""Anti-draining rules. In memory for clarity; a real bank keeps this in its database."""
from __future__ import annotations

import time
from dataclasses import dataclass
from decimal import Decimal


class Rejected(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


class Clock:
    """Injectable clock so time-based rules can be tested."""
    def __init__(self) -> None:
        self.offset = 0.0

    def now(self) -> float:
        return time.time() + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


@dataclass(frozen=True)
class DeviceContext:
    device_fingerprint: str
    is_screen_sharing: bool
    is_rooted_or_emulator: bool
    behavioral_trust_score: float


@dataclass(frozen=True)
class Event:
    at: float
    user_id: str
    action: str
    recipient: str
    amount: Decimal
    device: str


class TransactionRiskEngine:
    COOLDOWN_SECONDS = 2 * 3600
    COOLDOWN_LIMIT = Decimal("5000")      # total of transfers + top-ups from a new device
    TOPUPS_TO_NEW_NUMBERS_PER_HOUR = 2
    HIGH_BILL = Decimal("20000")
    TRUST_AFTER_SECONDS = 24 * 3600       # a payee saved or first paid just now is not yet trusted
    MIN_TRUST_SCORE = 0.75
    DRAIN_RATIO = Decimal("0.80")

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.devices: dict[tuple[str, str], float] = {}
        self.saved: dict[tuple[str, str, str], float] = {}   # (user, action, recipient) -> saved at
        self.events: list[Event] = []

    def register_device(self, user_id: str, fingerprint: str, first_seen: float | None = None) -> None:
        self.devices.setdefault((user_id, fingerprint), self.clock.now() if first_seen is None else first_seen)

    def save_payee(self, user_id: str, action: str, recipient: str, saved_at: float | None = None) -> None:
        self.saved.setdefault((user_id, action, recipient), self.clock.now() if saved_at is None else saved_at)

    def _is_trusted(self, user_id: str, action: str, recipient: str) -> bool:
        cutoff = self.clock.now() - self.TRUST_AFTER_SECONDS
        if self.saved.get((user_id, action, recipient), float("inf")) <= cutoff:
            return True
        return any(e.at <= cutoff and (e.user_id, e.action, e.recipient) == (user_id, action, recipient)
                   for e in self.events)

    def check(self, user_id: str, action: str, recipient: str, amount: Decimal,
              balance: Decimal, ctx: DeviceContext) -> None:
        """Raises Rejected. Device flags are reported by the client, so treat them as one signal only."""
        now = self.clock.now()
        if ctx.is_screen_sharing is not False:
            raise Rejected("SCREEN_SHARING", "Stop screen sharing before making payments.")
        if ctx.is_rooted_or_emulator is not False:
            raise Rejected("UNSAFE_DEVICE", "Rooted devices and emulators cannot make payments.")
        if not self.MIN_TRUST_SCORE <= ctx.behavioral_trust_score <= 1:
            raise Rejected("LOW_TRUST_SCORE", "Behaviour check failed.")

        first_seen = self.devices.get((user_id, ctx.device_fingerprint))
        if first_seen is None:
            raise Rejected("UNKNOWN_DEVICE", "This device is not bound to the account.")
        if now - first_seen < self.COOLDOWN_SECONDS and action in ("transfer", "mobile_topup"):
            used = sum((e.amount for e in self.events
                        if e.user_id == user_id and e.device == ctx.device_fingerprint
                        and e.action in ("transfer", "mobile_topup")), Decimal(0))
            if used + amount > self.COOLDOWN_LIMIT:
                raise Rejected("NEW_DEVICE_COOLDOWN", "New device: PKR 5,000 limit for the first 2 hours.")

        trusted = self._is_trusted(user_id, action, recipient)
        if action == "mobile_topup" and not trusted:
            recent = sum(1 for e in self.events
                         if e.user_id == user_id and e.action == "mobile_topup" and now - e.at < 3600
                         and not self._is_trusted(user_id, e.action, e.recipient))
            if recent >= self.TOPUPS_TO_NEW_NUMBERS_PER_HOUR:
                raise Rejected("TOPUP_VELOCITY", "Too many top-ups to new numbers in one hour.")
        if action == "pay_bill" and not trusted and amount >= self.HIGH_BILL:
            raise Rejected("UNKNOWN_HIGH_BILL", "Large bill for a consumer number you have not saved or paid before.")
        if action == "transfer" and not trusted and amount >= balance * self.DRAIN_RATIO:
            raise Rejected("ACCOUNT_DRAIN", "Sending most of your balance to a new recipient is blocked.")

    def record(self, user_id: str, action: str, recipient: str, amount: Decimal, device: str) -> None:
        self.events.append(Event(self.clock.now(), user_id, action, recipient, amount, device))
