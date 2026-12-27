"""Deterministic synthetic UPI transaction generator for training and testing Module 2.

Produces realistic normal user payment histories and clearly labeled synthetic anomaly
scenarios so evaluation can be performed with a chronological split and zero data leakage.
"""

from datetime import datetime, timedelta, timezone
import random
from typing import Any, Dict, List, Optional


DEFAULT_NORMAL_RECIPIENTS = [
    ("priya@kavachupi", "Priya Sharma", True),
    ("groceries@kavachupi", "FreshMart Groceries", True),
    ("rent.owner@kavachupi", "Rajesh Verma", True),
    ("coffee.hub@kavachupi", "BlueBean Coffee", False),
    ("metro.pass@kavachupi", "City Metro", True),
]

DEFAULT_COMMON_AMOUNTS = [120.0, 250.0, 450.0, 500.0, 800.0, 1200.0, 1500.0, 2500.0]


def generate_normal_history(
    count: int = 40,
    seed: int = 42,
    end_time: Optional[datetime] = None,
    avg_daily_txns: float = 1.5,
) -> List[Dict[str, Any]]:
    """Generate chronologically ordered normal synthetic UPI transactions."""
    rng = random.Random(seed)
    now = end_time or datetime(2026, 12, 20, 18, 0, 0, tzinfo=timezone.utc)

    # Spread transactions backwards across days
    span_hours = max(int((count / max(avg_daily_txns, 0.2)) * 24), 48)
    start_time = now - timedelta(hours=span_hours)

    records: List[Dict[str, Any]] = []
    current_dt = start_time
    step_hours = span_hours / max(count, 1)

    for i in range(count):
        # Jitter time while keeping normal daytime hours (8:00 - 21:00 UTC)
        delta_h = max(1.0, rng.gauss(step_hours, step_hours * 0.35))
        current_dt = current_dt + timedelta(hours=delta_h)
        normal_hour = rng.choice([9, 10, 11, 12, 13, 14, 17, 18, 19, 20])
        tx_time = current_dt.replace(
            hour=normal_hour,
            minute=rng.randint(0, 59),
            second=rng.randint(0, 59),
            microsecond=0,
        )

        # Ensure strict monotonic chronological ordering
        if records and tx_time <= records[-1]["created_at"]:
            tx_time = records[-1]["created_at"] + timedelta(minutes=rng.randint(25, 180))

        # Pick mostly frequent recipients and typical amounts
        if rng.random() < 0.85:
            upi_id, name, is_trusted = rng.choice(DEFAULT_NORMAL_RECIPIENTS[:4])
        else:
            upi_id, name, is_trusted = DEFAULT_NORMAL_RECIPIENTS[4]

        base_amount = rng.choice(DEFAULT_COMMON_AMOUNTS)
        amount = round(max(50.0, base_amount * rng.uniform(0.9, 1.1)), 2)

        records.append(
            {
                "id": f"syn-norm-{i+1}",
                "recipient_upi_id": upi_id,
                "recipient_name": name,
                "recipient_is_trusted": is_trusted,
                "amount": amount,
                "created_at": tx_time,
                "label": "normal",
                "scenario": "baseline_habit",
            }
        )

    return records


def generate_test_scenarios(
    last_normal_time: datetime,
    seed: int = 123,
) -> List[Dict[str, Any]]:
    """Generate labeled normal + anomalous test transactions strictly AFTER training history."""
    rng = random.Random(seed)
    t = last_normal_time

    return [
        # Normal control transactions
        {
            "id": "syn-test-norm-1",
            "recipient_upi_id": "groceries@kavachupi",
            "recipient_name": "FreshMart Groceries",
            "recipient_is_trusted": True,
            "amount": round(480.0 + rng.uniform(-30, 30), 2),
            "created_at": (t + timedelta(hours=18)).replace(hour=13, minute=15),
            "label": "normal",
            "scenario": "typical_grocery_payment",
        },
        {
            "id": "syn-test-norm-2",
            "recipient_upi_id": "priya@kavachupi",
            "recipient_name": "Priya Sharma",
            "recipient_is_trusted": True,
            "amount": 1200.0,
            "created_at": (t + timedelta(days=1, hours=20)).replace(hour=19, minute=30),
            "label": "normal",
            "scenario": "typical_trusted_contact",
        },
        # Anomaly 1: Sudden amount spike to first-time recipient at unusual hour (Critical)
        {
            "id": "syn-test-anom-1",
            "recipient_upi_id": "unknown.crypto99@kavachupi",
            "recipient_name": "Unknown Merchant",
            "recipient_is_trusted": False,
            "amount": 28500.0,
            "created_at": (t + timedelta(days=2)).replace(hour=2, minute=40),
            "label": "anomaly",
            "scenario": "amount_spike_unusual_hour_new_recipient",
        },
        # Anomaly 2: First-time recipient at odd hour
        {
            "id": "syn-test-anom-2",
            "recipient_upi_id": "quickloan.desk@kavachupi",
            "recipient_name": "QuickLoan Desk",
            "recipient_is_trusted": False,
            "amount": 6500.0,
            "created_at": (t + timedelta(days=3)).replace(hour=3, minute=10),
            "label": "anomaly",
            "scenario": "new_recipient_late_night",
        },
        # Anomaly 3: Sudden large amount to a normal recipient
        {
            "id": "syn-test-anom-3",
            "recipient_upi_id": "coffee.hub@kavachupi",
            "recipient_name": "BlueBean Coffee",
            "recipient_is_trusted": False,
            "amount": 14000.0,
            "created_at": (t + timedelta(days=4)).replace(hour=14, minute=20),
            "label": "anomaly",
            "scenario": "sudden_amount_spike",
        },
        # Anomaly 4: Rapid burst of transactions in a short period
        {
            "id": "syn-test-anom-4a",
            "recipient_upi_id": "wallet.topup1@kavachupi",
            "recipient_name": "Wallet Topup 1",
            "recipient_is_trusted": False,
            "amount": 1800.0,
            "created_at": (t + timedelta(days=5)).replace(hour=16, minute=0),
            "label": "anomaly",
            "scenario": "burst_seed_1",
        },
        {
            "id": "syn-test-anom-4b",
            "recipient_upi_id": "wallet.topup2@kavachupi",
            "recipient_name": "Wallet Topup 2",
            "recipient_is_trusted": False,
            "amount": 1900.0,
            "created_at": (t + timedelta(days=5)).replace(hour=16, minute=3),
            "label": "anomaly",
            "scenario": "burst_seed_2",
        },
        {
            "id": "syn-test-anom-4c",
            "recipient_upi_id": "wallet.topup3@kavachupi",
            "recipient_name": "Wallet Topup 3",
            "recipient_is_trusted": False,
            "amount": 2100.0,
            "created_at": (t + timedelta(days=5)).replace(hour=16, minute=6),
            "label": "anomaly",
            "scenario": "burst_third_in_6min",
        },
    ]
