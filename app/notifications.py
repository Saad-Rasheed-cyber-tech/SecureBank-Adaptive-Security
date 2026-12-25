"""Customer notifications and security alerts (in-app, plus optional SMTP/SMS dispatch)."""
import smtplib
from email.message import EmailMessage

import requests
from flask import current_app

from .extensions import db
from .models import Notification, SecurityAlert


def notify(user, category: str, title: str, message: str, *, send_email: bool = False):
    """Create an in-app notification and optionally dispatch to configured email/SMS providers.

    Never include OTPs, passwords, full card numbers, or private keys in notifications.
    """
    n = Notification(user_id=user.id, category=category, title=title[:120], message=message[:300], channel="in_app")
    db.session.add(n)

    cfg = current_app.config
    if send_email and cfg.get("OTP_DELIVERY") == "smtp" and cfg.get("SMTP_HOST"):
        try:
            msg = EmailMessage()
            msg["Subject"] = f"Secure Bank: {title[:80]}"
            msg["From"] = cfg.get("SMTP_FROM") or cfg.get("SMTP_USER")
            msg["To"] = user.email
            msg.set_content(message)
            with smtplib.SMTP(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=5) as smtp:
                smtp.starttls()
                if cfg.get("SMTP_USER"):
                    smtp.login(cfg["SMTP_USER"], cfg.get("SMTP_PASSWORD") or "")
                smtp.send_message(msg)
        except Exception:
            pass  # notification delivery failure must not roll back core banking state

    if send_email and cfg.get("SMS_WEBHOOK_URL") and user.phone:
        try:
            headers = {"Authorization": f"Bearer {cfg['SMS_API_KEY']}"} if cfg.get("SMS_API_KEY") else {}
            requests.post(cfg["SMS_WEBHOOK_URL"], json={"to": user.phone, "message": message[:160]},
                          headers=headers, timeout=4)
        except Exception:
            pass
    return n


def alert(user, category: str, severity: str, title: str, message: str):
    """Record a customer-visible security alert."""
    a = SecurityAlert(
        user_id=user.id,
        category=category[:50],
        severity=severity if severity in ("INFO", "WARN", "HIGH", "CRITICAL") else "WARN",
        title=title[:120],
        message=message[:300],
    )
    db.session.add(a)
    return a
