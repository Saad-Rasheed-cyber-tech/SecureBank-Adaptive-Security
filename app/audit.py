import hashlib
import json

from .extensions import db
from .models import AuditLog, utcnow

GENESIS = "0" * 64


def _digest(prev_hash, ts, actor, event, details):
    material = "|".join([prev_hash, ts.isoformat(), str(actor), event, details])
    return hashlib.sha256(material.encode()).hexdigest()


def audit(event, actor_id=None, **details):
    """Append an event to the hash chain. Callers must pass identifiers only, never secrets."""
    last = AuditLog.query.order_by(AuditLog.id.desc()).first()
    prev = last.entry_hash if last else GENESIS
    ts = utcnow()
    body = json.dumps(details, sort_keys=True, default=str)
    db.session.add(AuditLog(
        ts=ts, actor_user_id=actor_id, event=event, details=body,
        prev_hash=prev, entry_hash=_digest(prev, ts, actor_id, event, body),
    ))


def verify_chain():
    prev = GENESIS
    count = 0
    for row in AuditLog.query.order_by(AuditLog.id).all():
        expected = _digest(prev, row.ts, row.actor_user_id, row.event, row.details)
        if row.prev_hash != prev or row.entry_hash != expected:
            return {"ok": False, "broken_at_id": row.id, "checked": count}
        prev = row.entry_hash
        count += 1
    return {"ok": True, "checked": count}
