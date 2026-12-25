"""Phishing link and payment QR checks. Heuristics lower risk; they cannot prove a link is safe."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from dataclasses import dataclass
from decimal import Decimal
from urllib.parse import parse_qsl, urlencode, urlsplit


@dataclass(frozen=True)
class ScanResult:
    verdict: str                 # SAFE | SUSPICIOUS | BLOCK
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class QRPayment:
    merchant_id: str
    amount: str


class ThreatScanner:
    OFFICIAL_DOMAINS = ("securebank.pk",)
    BRAND = "securebank"
    BAD_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "rest"}
    KEYWORDS = ("login", "verify", "otp", "password", "unlock", "update-account", "prize", "reward", "kyc")

    def __init__(self, qr_key: bytes, merchants: set[str]) -> None:
        # HMAC (not ML-DSA): an ML-DSA-65 signature is 3309 bytes and does not fit in a QR code.
        # Only the bank holds this key, and only the bank creates and checks these codes.
        self._qr_key = qr_key
        self.merchants = merchants

    def scan_url(self, url: str) -> ScanResult:
        block: list[str] = []
        warn: list[str] = []
        try:
            parts = urlsplit(url.strip())
            host = (parts.hostname or "").rstrip(".").lower()
            _ = parts.port
        except ValueError:
            return ScanResult("BLOCK", ("Malformed URL",))
        if parts.scheme not in ("http", "https") or not host or "\\" in url:
            return ScanResult("BLOCK", ("Not a normal web address",))

        official = any(host == d or host.endswith("." + d) for d in self.OFFICIAL_DOMAINS)
        if parts.username is not None:
            block.append("Text before '@' hides the real destination")
        if not host.isascii() or any(label.startswith("xn--") for label in host.split(".")):
            block.append("Punycode / lookalike characters in the domain")
        try:
            ipaddress.ip_address(host)
            block.append("Uses an IP address instead of a domain name")
        except ValueError:
            if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+))*", host):
                block.append("Disguised numeric address")
        if not official:
            squashed = host.translate(str.maketrans("013457", "oieast")).replace("-", "").replace(".", "")
            if self.BRAND in squashed or "securebamk" in squashed or "secure8ank" in host:
                block.append("Imitates the Secure Bank name")
            if host.split(".")[-1] in self.BAD_TLDS:
                warn.append("Domain ending often used by scams")
            if any(k in url.lower() for k in self.KEYWORDS):
                warn.append("Contains words used to steal credentials")
        if parts.scheme != "https":
            warn.append("Not encrypted (http)")

        if block or len(warn) >= 2:
            return ScanResult("BLOCK", tuple(block + warn))
        return ScanResult("SUSPICIOUS" if warn else "SAFE", tuple(warn))

    def _mac(self, merchant_id: str, amount: str) -> str:
        message = urlencode({"merchant_id": merchant_id, "amount": amount}).encode()
        return hmac.new(self._qr_key, b"securebank-qr-v1|" + message, hashlib.sha256).hexdigest()

    def make_qr(self, merchant_id: str, amount: str) -> str:
        return "securebank://pay?" + urlencode(
            {"merchant_id": merchant_id, "amount": amount, "sig": self._mac(merchant_id, amount)})

    def validate_qr(self, content: str) -> QRPayment:
        """Returns the payment details or raises ValueError. Only the signed bank format is accepted."""
        if len(content) > 512:
            raise ValueError("QR content too long")
        parts = urlsplit(content)
        if (parts.scheme, parts.netloc, parts.path, parts.fragment) != ("securebank", "pay", "", ""):
            raise ValueError("Not a Secure Bank payment QR (links and other formats are rejected)")
        pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
        data = dict(pairs)
        if len(pairs) != 3 or set(data) != {"merchant_id", "amount", "sig"}:
            raise ValueError("Unexpected or repeated QR fields")
        if not data["sig"].isascii() or not hmac.compare_digest(data["sig"], self._mac(data["merchant_id"], data["amount"])):
            raise ValueError("Signature mismatch: the QR code was altered")
        if data["merchant_id"] not in self.merchants:
            raise ValueError("Unknown merchant")
        if not re.fullmatch(r"\d{1,9}\.\d{2}", data["amount"]) or Decimal(data["amount"]) <= 0:
            raise ValueError("Invalid amount")
        return QRPayment(data["merchant_id"], data["amount"])
