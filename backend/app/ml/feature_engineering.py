"""Feature engineering and statistical behaviour profiling for KavachUPI Module 2.

Every function strictly uses only historical transactions occurring prior to the
target transaction timestamp so that no future information leaks into features.
"""

from collections import Counter
from datetime import datetime, timedelta, timezone
import math
import statistics
from typing import Any, Dict, List, Optional, Set, Tuple


FEATURE_NAMES: List[str] = [
    "amount",
    "amount_to_avg_ratio",
    "amount_to_median_ratio",
    "amount_zscore",
    "hour_sin",
    "hour_cos",
    "hour_frequency_share",
    "is_first_time_recipient",
    "recipient_txn_count",
    "recipient_is_trusted",
    "txns_in_burst_window",
    "txns_in_last_24h",
    "frequency_ratio_24h",
    "minutes_since_last_txn",
]


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def build_statistical_profile(
    transactions: List[Dict[str, Any]],
    trusted_upi_ids: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Compute a user's baseline behavioural profile from historical transactions.

    Each transaction dict must contain:
      - amount (float)
      - recipient_upi_id (str)
      - created_at (datetime)
    Optional:
      - recipient_name (str)
    """
    trusted_set = {u.strip().lower() for u in (trusted_upi_ids or set())}

    if not transactions:
        return {
            "transaction_count": 0,
            "avg_amount": 0.0,
            "median_amount": 0.0,
            "std_amount": 0.0,
            "daily_frequency": 0.0,
            "weekly_frequency": 0.0,
            "avg_interval_minutes": 0.0,
            "median_interval_minutes": 0.0,
            "top_recipients": [],
            "recipient_counts": {},
            "normal_hours": [],
            "hour_distribution": {},
            "common_amounts": [],
            "profile_window_start": None,
            "profile_window_end": None,
        }

    # Chronological sort
    sorted_txns = sorted(transactions, key=lambda x: _ensure_utc(x["created_at"]))
    amounts = [float(t["amount"]) for t in sorted_txns]
    timestamps = [_ensure_utc(t["created_at"]) for t in sorted_txns]

    avg_amount = float(sum(amounts) / len(amounts))
    median_amount = float(statistics.median(amounts))
    std_amount = float(statistics.pstdev(amounts)) if len(amounts) > 1 else 0.0

    # Time span and frequency
    window_start = timestamps[0]
    window_end = timestamps[-1]
    span_days = max((window_end - window_start).total_seconds() / 86400.0, 1.0)
    daily_frequency = len(sorted_txns) / span_days
    weekly_frequency = daily_frequency * 7.0

    # Typical transaction intervals (minutes)
    intervals: List[float] = []
    for i in range(1, len(timestamps)):
        diff_min = (timestamps[i] - timestamps[i - 1]).total_seconds() / 60.0
        intervals.append(max(diff_min, 0.0))
    avg_interval = float(sum(intervals) / len(intervals)) if intervals else 0.0
    median_interval = float(statistics.median(intervals)) if intervals else 0.0

    # Recipient frequencies
    rec_counter: Counter = Counter()
    rec_names: Dict[str, str] = {}
    for t in sorted_txns:
        upi = str(t["recipient_upi_id"]).strip().lower()
        rec_counter[upi] += 1
        if t.get("recipient_name"):
            rec_names[upi] = str(t["recipient_name"])

    top_recipients = [
        {
            "upi_id": upi,
            "name": rec_names.get(upi, upi.split("@")[0]),
            "count": count,
            "share": round(count / len(sorted_txns), 4),
            "is_trusted": upi in trusted_set,
        }
        for upi, count in rec_counter.most_common(10)
    ]

    # Normal transaction hours (0-23)
    hour_counter: Counter = Counter(ts.hour for ts in timestamps)
    hour_distribution = {
        str(h): round(hour_counter[h] / len(sorted_txns), 4)
        for h in sorted(hour_counter.keys())
    }
    # Hours representing >= 5% of activity (or top hours if small dataset)
    normal_hours = sorted(
        [h for h, cnt in hour_counter.items() if (cnt / len(sorted_txns)) >= 0.05]
    )
    if not normal_hours:
        normal_hours = sorted([h for h, _ in hour_counter.most_common(6)])

    # Frequently used transaction amounts (bucketed to nearest ₹50)
    bucket_counter: Counter = Counter(round(a / 50.0) * 50.0 for a in amounts)
    common_amounts = [
        {"amount_bucket": float(amt), "count": cnt}
        for amt, cnt in bucket_counter.most_common(6)
    ]

    return {
        "transaction_count": len(sorted_txns),
        "avg_amount": round(avg_amount, 2),
        "median_amount": round(median_amount, 2),
        "std_amount": round(std_amount, 2),
        "daily_frequency": round(daily_frequency, 3),
        "weekly_frequency": round(weekly_frequency, 3),
        "avg_interval_minutes": round(avg_interval, 2),
        "median_interval_minutes": round(median_interval, 2),
        "top_recipients": top_recipients,
        "recipient_counts": dict(rec_counter),
        "normal_hours": normal_hours,
        "hour_distribution": hour_distribution,
        "common_amounts": common_amounts,
        "profile_window_start": window_start,
        "profile_window_end": window_end,
    }


def extract_transaction_features(
    candidate: Dict[str, Any],
    prior_history: List[Dict[str, Any]],
    profile: Dict[str, Any],
    trusted_upi_ids: Optional[Set[str]] = None,
    burst_window_minutes: int = 15,
) -> Tuple[List[float], Dict[str, float]]:
    """Extract engineered numerical features for a single transaction.

    Strictly filters `prior_history` to timestamps <= candidate timestamp (and not
    the candidate's own ID) to guarantee zero data leakage.
    """
    trusted_set = {u.strip().lower() for u in (trusted_upi_ids or set())}
    cand_id = candidate.get("id")
    cand_time = _ensure_utc(candidate["created_at"])
    cand_amount = float(candidate["amount"])
    cand_upi = str(candidate["recipient_upi_id"]).strip().lower()
    cand_hour = cand_time.hour

    # Enforce strict temporal causality (prior transactions only)
    valid_prior = [
        t
        for t in prior_history
        if _ensure_utc(t["created_at"]) < cand_time and (cand_id is None or t.get("id") != cand_id)
    ]

    avg_amt = max(float(profile.get("avg_amount", 0.0)), 1.0)
    med_amt = max(float(profile.get("median_amount", 0.0)), 1.0)
    std_amt = float(profile.get("std_amount", 0.0))

    amount_to_avg_ratio = cand_amount / avg_amt if profile.get("transaction_count", 0) > 0 else 1.0
    amount_to_median_ratio = cand_amount / med_amt if profile.get("transaction_count", 0) > 0 else 1.0
    if std_amt > 1.0:
        amount_zscore = (cand_amount - avg_amt) / std_amt
    else:
        amount_zscore = (amount_to_avg_ratio - 1.0) if profile.get("transaction_count", 0) > 0 else 0.0

    # Cyclical hour encoding
    hour_rad = 2.0 * math.pi * cand_hour / 24.0
    hour_sin = math.sin(hour_rad)
    hour_cos = math.cos(hour_rad)

    hour_dist = profile.get("hour_distribution", {})
    hour_frequency_share = float(hour_dist.get(str(cand_hour), 0.0))

    # Recipient familiarity from strictly prior history
    recipient_txn_count = sum(
        1 for t in valid_prior if str(t["recipient_upi_id"]).strip().lower() == cand_upi
    )
    is_first_time_recipient = 1.0 if recipient_txn_count == 0 else 0.0
    recipient_is_trusted = 1.0 if (cand_upi in trusted_set or candidate.get("recipient_is_trusted")) else 0.0

    # Short-term burst & 24h frequency
    burst_cutoff = cand_time - timedelta(minutes=burst_window_minutes)
    day_cutoff = cand_time - timedelta(hours=24)

    txns_in_burst_window = float(
        sum(1 for t in valid_prior if _ensure_utc(t["created_at"]) >= burst_cutoff)
    )
    txns_in_last_24h = float(
        sum(1 for t in valid_prior if _ensure_utc(t["created_at"]) >= day_cutoff)
    )
    baseline_daily = max(float(profile.get("daily_frequency", 0.0)), 1.0)
    frequency_ratio_24h = txns_in_last_24h / baseline_daily

    # Minutes since immediately preceding transaction
    if valid_prior:
        last_ts = max(_ensure_utc(t["created_at"]) for t in valid_prior)
        minutes_since_last_txn = max((cand_time - last_ts).total_seconds() / 60.0, 0.0)
    else:
        minutes_since_last_txn = 1440.0

    feature_dict: Dict[str, float] = {
        "amount": round(cand_amount, 4),
        "amount_to_avg_ratio": round(amount_to_avg_ratio, 4),
        "amount_to_median_ratio": round(amount_to_median_ratio, 4),
        "amount_zscore": round(amount_zscore, 4),
        "hour_sin": round(hour_sin, 4),
        "hour_cos": round(hour_cos, 4),
        "hour_frequency_share": round(hour_frequency_share, 4),
        "is_first_time_recipient": is_first_time_recipient,
        "recipient_txn_count": float(recipient_txn_count),
        "recipient_is_trusted": recipient_is_trusted,
        "txns_in_burst_window": txns_in_burst_window,
        "txns_in_last_24h": txns_in_last_24h,
        "frequency_ratio_24h": round(frequency_ratio_24h, 4),
        "minutes_since_last_txn": round(minutes_since_last_txn, 2),
    }
    vector = [feature_dict[name] for name in FEATURE_NAMES]
    return vector, feature_dict
