"""Rolling-window velocity & split-transaction pattern detector for Module 3."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Set

from app.security_engine.config import DEFAULT_SECURITY_POLICY, TransactionSecurityPolicy


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def detect_velocity_anomalies(
    candidate_amount: float,
    candidate_recipient_upi: str,
    candidate_time: datetime,
    recent_transactions: List[Dict[str, Any]],
    known_recipients: Set[str],
    policy: TransactionSecurityPolicy = DEFAULT_SECURITY_POLICY,
) -> Dict[str, Any]:
    """Evaluate split-transaction velocity patterns over a rolling time window."""
    cand_ts = _ensure_utc(candidate_time)
    cand_upi = candidate_recipient_upi.strip().lower()
    window_start = cand_ts - timedelta(minutes=policy.velocity_window_minutes)

    in_window = [
        t
        for t in recent_transactions
        if window_start <= _ensure_utc(t["created_at"]) < cand_ts
    ]

    window_count = len(in_window) + 1
    combined_value = sum(float(t["amount"]) for t in in_window) + float(candidate_amount)

    # New recipients paid within the rolling window (including candidate if new)
    new_recipients_in_window: Set[str] = set()
    for t in in_window:
        upi = str(t["recipient_upi_id"]).strip().lower()
        if upi not in known_recipients:
            new_recipients_in_window.add(upi)
    if cand_upi not in known_recipients:
        new_recipients_in_window.add(cand_upi)

    # Rapid consecutive check
    rapid_consecutive = False
    if in_window:
        latest_ts = max(_ensure_utc(t["created_at"]) for t in in_window)
        gap_seconds = (cand_ts - latest_ts).total_seconds()
        if 0 <= gap_seconds <= policy.rapid_consecutive_seconds:
            rapid_consecutive = True

    flags: List[Dict[str, str]] = []
    if window_count >= policy.velocity_max_txns:
        flags.append(
            {
                "code": "VELOCITY_HIGH_COUNT",
                "explanation": (
                    f"{window_count} transactions within {policy.velocity_window_minutes} minutes "
                    f"(threshold: {policy.velocity_max_txns})."
                ),
            }
        )
    if combined_value >= policy.velocity_max_combined_value and len(in_window) >= 1:
        flags.append(
            {
                "code": "VELOCITY_COMBINED_VALUE",
                "explanation": (
                    f"Combined value ₹{combined_value:,.2f} across {window_count} transactions "
                    f"in {policy.velocity_window_minutes} minutes exceeds ₹{policy.velocity_max_combined_value:,.2f}."
                ),
            }
        )
    if len(new_recipients_in_window) >= policy.velocity_max_new_recipients and len(in_window) >= 1:
        flags.append(
            {
                "code": "VELOCITY_MULTIPLE_NEW_RECIPIENTS",
                "explanation": (
                    f"Payments to {len(new_recipients_in_window)} distinct new recipients "
                    f"within {policy.velocity_window_minutes} minutes."
                ),
            }
        )
    if rapid_consecutive:
        flags.append(
            {
                "code": "VELOCITY_RAPID_CONSECUTIVE",
                "explanation": (
                    f"Consecutive transaction initiated within {policy.rapid_consecutive_seconds} seconds "
                    "of the previous payment."
                ),
            }
        )

    return {
        "flags": flags,
        "window_count": window_count,
        "combined_value": round(combined_value, 2),
        "new_recipients_count": len(new_recipients_in_window),
        "is_suspicious": len(flags) > 0,
    }
