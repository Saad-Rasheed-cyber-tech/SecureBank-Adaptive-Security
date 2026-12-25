"""Risk-based transaction and account-takeover fraud detection engine.

Combines deterministic behavioral rules, mule-account/velocity heuristics, and
unsupervised anomaly detection (IsolationForest over customer transaction baselines).
Never permanently blocks a customer on an uncertain ML prediction alone.
"""
import json
import math
from datetime import timedelta

import numpy as np
from sklearn.ensemble import IsolationForest

from .extensions import db
from .ledger import fmt_minor
from .models import Account, Beneficiary, FraudAssessment, FraudCase, Transaction, User, utcnow
from .notifications import alert, notify

# Reference baseline distribution (normal retail banking behavior features:
# [log1p(amount_pkr), amount_ratio_to_avg, tx_last_10m, tx_last_24h, ben_age_hours, is_new_device, odd_hour])
_RNG = np.random.default_rng(42)
_BASELINE = np.column_stack([
    _RNG.normal(8.0, 1.2, 200),       # ~PKR 3,000 median
    _RNG.uniform(0.2, 2.0, 200),      # 0.2x - 2x avg
    _RNG.integers(0, 2, 200),         # 0-1 rapid tx
    _RNG.integers(0, 4, 200),         # 0-3 daily tx
    _RNG.uniform(24.0, 720.0, 200),   # established beneficiary
    np.zeros(200),                    # known device
    np.zeros(200),                    # daytime
])
_ANOMALY_DETECTOR = IsolationForest(contamination=0.05, random_state=42).fit(_BASELINE)


def evaluate_transfer_risk(user: User, src_acct: Account, dst_acct: Account,
                           amount_minor: int, *, is_new_device: bool = False,
                           beneficiary: Beneficiary | None = None,
                           high_value_threshold_minor: int = 5_000_000) -> dict:
    """Assess transfer risk using rules, behavioral history, and anomaly scoring."""
    now = utcnow()
    reasons = []
    rule_score = 0

    # Historical completed outgoing transfers for this customer
    hist = (Transaction.query.filter_by(user_id=user.id, kind="transfer", status="COMPLETED")
            .order_by(Transaction.created_at.desc()).limit(50).all())
    avg_minor = (sum(t.amount_minor for t in hist) / len(hist)) if hist else 1_500_000  # PKR 15,000 baseline
    amount_ratio = amount_minor / max(avg_minor, 100_000)

    if amount_minor >= high_value_threshold_minor:
        rule_score += 20
        reasons.append(f"High-value transfer (PKR {fmt_minor(amount_minor)}) requires enhanced verification")

    if len(hist) >= 2 and amount_minor > avg_minor * 3.5:
        rule_score += 20
        reasons.append(f"Amount is {amount_ratio:.1f}x above your typical transfer pattern")
    elif len(hist) < 2 and amount_minor > 5_000_000:
        rule_score += 12
        reasons.append("Large transfer on a newly established transfer history")

    # Velocity checks
    tx_10m = Transaction.query.filter(
        Transaction.user_id == user.id,
        Transaction.kind == "transfer",
        Transaction.created_at >= now - timedelta(minutes=10),
    ).count()
    tx_1h = Transaction.query.filter(
        Transaction.user_id == user.id,
        Transaction.kind == "transfer",
        Transaction.created_at >= now - timedelta(hours=1),
    ).count()
    tx_24h = Transaction.query.filter(
        Transaction.user_id == user.id,
        Transaction.kind == "transfer",
        Transaction.created_at >= now - timedelta(hours=24),
    ).count()

    if tx_10m >= 3:
        rule_score += 24
        reasons.append(f"Rapid repeated transfers detected ({tx_10m} attempts within 10 minutes)")
    elif tx_1h >= 4:
        rule_score += 15
        reasons.append("Elevated hourly transfer frequency")

    # New beneficiary cooling-off indicator
    ben_age_hours = 72.0
    if beneficiary:
        ben_age_hours = max(0.0, (now - beneficiary.created_at).total_seconds() / 3600.0)
        if ben_age_hours < 0.5 and amount_minor >= 2_500_000:
            rule_score += 18
            reasons.append("High-value transfer to a newly added beneficiary")

    # Mule-account indicators:
    # 1) Destination receiving from many distinct senders in 24h
    fan_in = (db.session.query(Transaction.user_id).filter(
        Transaction.to_account_id == dst_acct.id,
        Transaction.status == "COMPLETED",
        Transaction.created_at >= now - timedelta(hours=24),
    ).distinct().count())
    if fan_in >= 3:
        rule_score += 28
        reasons.append("Destination account shows unusual multi-sender rapid inflow activity")

    # 2) Rapid pass-through (incoming deposit/transfer quickly drained)
    recent_in = (Transaction.query.filter(
        Transaction.to_account_id == src_acct.id,
        Transaction.status == "COMPLETED",
        Transaction.created_at >= now - timedelta(minutes=20),
    ).all())
    if recent_in:
        total_in = sum(t.amount_minor for t in recent_in)
        if total_in >= 2_000_000 and amount_minor >= 0.85 * total_in and is_new_device:
            rule_score += 24
            reasons.append("Rapid pass-through transfer shortly after incoming funds from an unrecognized device")

    # Device & odd-hour context
    if is_new_device:
        rule_score += 20
        reasons.append("Initiated from a newly recognized device session")

    odd_hour = int(0 <= now.hour <= 5 and amount_minor >= 10_000_000)
    if odd_hour:
        rule_score += 15
        reasons.append("Large late-night transfer outside normal activity hours")

    # Unsupervised ML anomaly score (bounded influence: max +20 pts so uncertain ML alone never blocks)
    amt_pkr = amount_minor / 100.0
    vec = np.array([[
        math.log1p(amt_pkr),
        min(amount_ratio, 20.0),
        float(tx_10m),
        float(tx_24h),
        min(ben_age_hours, 720.0),
        1.0 if is_new_device else 0.0,
        float(odd_hour),
    ]])
    raw_df = float(_ANOMALY_DETECTOR.decision_function(vec)[0])
    # Map decision_function (typical range [-0.25, +0.25]) -> [0, 1]
    ml_prob = max(0.0, min(1.0, 0.5 - raw_df * 2.0))
    ml_bonus = int(round(ml_prob * 20)) if ml_prob > 0.65 else 0
    if ml_bonus >= 12 and not reasons:
        reasons.append("Transfer pattern deviates from normal behavioral baseline")

    combined = min(100, rule_score + ml_bonus)

    if combined >= 85:
        decision = "BLOCK"
    elif combined >= 65:
        decision = "HOLD_FOR_REVIEW"
    elif combined >= 35:
        decision = "REQUIRE_ADDITIONAL_AUTH"
    else:
        decision = "ALLOW"

    if not reasons:
        reasons.append("Consistent with established account activity")

    return {
        "rule_score": rule_score,
        "ml_score": round(ml_prob, 4),
        "combined_score": combined,
        "decision": decision,
        "reasons": reasons,
        "features": {
            "amount_ratio_to_avg": round(amount_ratio, 2),
            "tx_10m": tx_10m,
            "tx_1h": tx_1h,
            "tx_24h": tx_24h,
            "beneficiary_age_hours": round(ben_age_hours, 2),
            "is_new_device": is_new_device,
            "fan_in_24h": fan_in,
        },
    }


def record_assessment(user: User, tx_id: str | None, event_type: str, result: dict,
                      create_case_if_flagged: bool = True) -> FraudAssessment:
    fa = FraudAssessment(
        tx_id=tx_id,
        user_id=user.id,
        event_type=event_type,
        rule_score=result["rule_score"],
        ml_score=result["ml_score"],
        combined_score=result["combined_score"],
        decision=result["decision"],
        reasons_json=json.dumps(result["reasons"]),
        features_json=json.dumps(result["features"]),
    )
    db.session.add(fa)
    db.session.flush()

    if create_case_if_flagged and result["decision"] in ("HOLD_FOR_REVIEW", "BLOCK"):
        sev = "CRITICAL" if result["decision"] == "BLOCK" else "HIGH"
        case = FraudCase(
            user_id=user.id,
            tx_id=tx_id,
            assessment_id=fa.id,
            severity=sev,
            status="OPEN",
            summary="; ".join(result["reasons"])[:235],
        )
        db.session.add(case)
        alert(
            user,
            "fraud_alert",
            sev,
            "Transaction Flagged for Security Protection" if result["decision"] == "HOLD_FOR_REVIEW" else "High-Risk Transfer Blocked",
            "; ".join(result["reasons"])[:295],
        )
        if result["decision"] == "BLOCK":
            notify(
                user,
                "security",
                "Suspicious Transfer Blocked",
                "A high-risk transfer attempt was blocked to protect your funds. You can review or appeal this decision in Security Center.",
                send_email=True,
            )
    db.session.commit()
    return fa


STEPUP_DECISIONS = ("REQUIRE_ADDITIONAL_AUTH", "HOLD_FOR_REVIEW")
_LEVELS = ["ALLOW", "REQUIRE_ADDITIONAL_AUTH", "HOLD_FOR_REVIEW", "BLOCK"]


def apply_transfer_policy(user: User, src_acct: Account, dst_acct: Account, amount_minor: int, result: dict, *,
                          is_new_device: bool, is_new_ip: bool,
                          high_value_minor: int = 5_000_000) -> dict:
    """Fixed, explainable rules that set a minimum decision on top of the score. They never lower it."""
    now = utcnow()
    sent = Transaction.query.filter_by(user_id=user.id, kind="transfer", status="COMPLETED")
    hist = sent.order_by(Transaction.created_at.desc()).limit(50).all()
    # Check the full history independently: the 50-row behavioral sample must not
    # accidentally make a previously paid recipient look new again.
    new_recipient = not Transaction.query.filter_by(
        user_id=user.id, kind="transfer", status="COMPLETED", to_account_id=dst_acct.id
    ).first()
    average = sum(t.amount_minor for t in hist) / len(hist) if hist else 0
    available = src_acct.balance_minor - src_acct.held_minor
    recent = Transaction.query.filter(Transaction.user_id == user.id, Transaction.kind == "transfer",
                                      Transaction.created_at >= now - timedelta(minutes=10)).count()

    high = amount_minor >= high_value_minor
    drain = amount_minor >= 1_000_000 and amount_minor >= 0.8 * available
    spike = len(hist) >= 2 and amount_minor >= 1_000_000 and amount_minor > 3.5 * average
    unfamiliar = (is_new_device or is_new_ip) and amount_minor >= 1_000_000
    odd_hour = (now + timedelta(hours=5)).hour < 5 and amount_minor >= 2_500_000  # Pakistan time

    reasons = []
    if high:
        reasons.append("High amount")
    if drain:
        reasons.append("This sends most or all of your available balance")
    if spike:
        reasons.append("Much larger than your usual transfers")
    if new_recipient:
        reasons.append("First transfer to this beneficiary: enhanced verification required")
        if amount_minor >= 2_500_000:
            reasons.append("Large amount to someone you have never paid")
    if unfamiliar:
        reasons.append("New device or network")
    if odd_hour:
        reasons.append("Large transfer between midnight and 5 am")
    if recent > 3:  # this request is already counted
        reasons.append("Several transfers within 10 minutes")

    # Every first payment to a beneficiary gets step-up authentication, even if the
    # beneficiary's account title was verified. Verification is not a trust signal.
    level = "REQUIRE_ADDITIONAL_AUTH" if (reasons or new_recipient) else "ALLOW"
    if (new_recipient and (high or drain or spike or (is_new_device and amount_minor >= 1_000_000))) or (unfamiliar and high):
        level = "HOLD_FOR_REVIEW"

    if reasons:
        old = [r for r in result["reasons"] if r != "Consistent with established account activity"]
        result["reasons"] = reasons + [r for r in old if r.startswith("Destination account") or r.startswith("Rapid pass")]
    if _LEVELS.index(level) > _LEVELS.index(result["decision"]):
        result["decision"] = level
        result["combined_score"] = max(result["combined_score"], {1: 35, 2: 65}[_LEVELS.index(level)])
    return result
