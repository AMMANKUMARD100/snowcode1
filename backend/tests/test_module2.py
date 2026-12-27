"""Comprehensive pytest suite for KavachUPI Module 2: AI Behaviour Analysis Engine."""

from datetime import datetime, timedelta, timezone
import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
os.environ["DATABASE_URL"] = "sqlite:///./test_kavachupi_m2.db"

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.ml.engine import BehaviourAnalysisEngine  # noqa: E402
from app.ml.synthetic_data import generate_normal_history, generate_test_scenarios  # noqa: E402
from app.models import Transaction  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if os.path.exists("test_kavachupi_m2.db"):
        os.remove("test_kavachupi_m2.db")


client = TestClient(app)


def _auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_ml_engine_synthetic_chronological_split_no_leakage():
    ml_engine = BehaviourAnalysisEngine()
    train_history = generate_normal_history(count=45, seed=42)
    last_train_time = train_history[-1]["created_at"]
    trusted = {"priya@kavachupi", "groceries@kavachupi", "rent.owner@kavachupi", "metro.pass@kavachupi"}

    trained = ml_engine.build_and_train(
        user_id="synthetic-user-1",
        transactions=train_history,
        trusted_upi_ids=trusted,
        persist_model=False,
    )
    assert trained["model_mode"] == "isolation_forest_hybrid"
    profile = trained["profile"]
    assert profile["transaction_count"] == 45
    assert profile["avg_amount"] > 0
    assert profile["median_amount"] > 0
    assert len(profile["top_recipients"]) > 0
    assert len(profile["normal_hours"]) > 0
    assert profile["daily_frequency"] > 0
    assert profile["weekly_frequency"] > 0
    assert profile["avg_interval_minutes"] > 0

    scenarios = generate_test_scenarios(last_normal_time=last_train_time, seed=123)
    rolling_history = list(train_history)
    results = {}

    for tx in scenarios:
        res = ml_engine.analyze_transaction(
            candidate=tx,
            prior_history=rolling_history,
            profile=profile,
            trusted_upi_ids=trusted,
            pipeline=trained["pipeline"],
        )
        results[tx["scenario"]] = res
        rolling_history.append(tx)

    # Normal control transactions should be Low risk
    assert results["typical_grocery_payment"]["risk_category"] == "Low"
    assert results["typical_trusted_contact"]["risk_category"] == "Low"

    # Severe anomaly (28.5k at 2:40 AM to first-time recipient) should be High or Critical
    severe = results["amount_spike_unusual_hour_new_recipient"]
    assert severe["risk_score"] >= 50.0
    assert severe["risk_category"] in ("High", "Critical")
    codes = {a["code"] for a in severe["anomalies"]}
    assert "AMOUNT_SPIKE" in codes
    assert "UNUSUAL_HOUR" in codes
    assert "FIRST_TIME_RECIPIENT" in codes

    # Sudden amount spike to known recipient
    spike = results["sudden_amount_spike"]
    assert spike["risk_score"] >= 30.0
    assert any(a["code"] == "AMOUNT_SPIKE" for a in spike["anomalies"])

    # Rapid burst (3rd transaction in 6 minutes)
    burst = results["burst_third_in_6min"]
    assert any(a["code"] == "BURST_ACTIVITY" for a in burst["anomalies"])
    assert burst["risk_score"] >= 30.0


def test_cold_start_rule_based_fallback():
    ml_engine = BehaviourAnalysisEngine()
    base_time = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
    small_history = [
        {
            "id": "cold-1",
            "recipient_upi_id": "friend@kavachupi",
            "amount": 300.0,
            "created_at": base_time - timedelta(days=2),
        },
        {
            "id": "cold-2",
            "recipient_upi_id": "friend@kavachupi",
            "amount": 450.0,
            "created_at": base_time - timedelta(days=1),
        },
    ]
    candidate = {
        "id": "cold-cand",
        "recipient_upi_id": "unknown.new@kavachupi",
        "amount": 26000.0,
        "created_at": base_time.replace(hour=2, minute=15),
    }
    res = ml_engine.analyze_transaction(
        candidate=candidate,
        prior_history=small_history,
    )
    assert res["detection_mode"] == "rule_based_fallback"
    assert res["risk_category"] in ("High", "Critical")
    codes = {a["code"] for a in res["anomalies"]}
    assert "COLD_START_VERY_HIGH_AMOUNT" in codes
    assert "COLD_START_LATE_NIGHT" in codes
    assert "FIRST_TIME_RECIPIENT" in codes


def test_module2_api_integration_with_module1():
    # Register user via Module 1
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Kavya Nair",
            "email": "kavya.ml@example.com",
            "phone": "9988776655",
            "password": "StrongPassword123!",
            "device_name": "Kavya Test Client",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    user_id = reg.json()["user"]["id"]

    # Add trusted recipient via Module 1
    client.post(
        "/api/v1/recipients",
        headers=_auth_headers(token),
        json={"name": "Priya Sharma", "upi_id": "priya@kavachupi", "is_trusted": True},
    )

    # Seed 25 normal transactions directly into Module 1 Transaction table
    db = SessionLocal()
    try:
        syn_txns = generate_normal_history(count=25, seed=99)
        for tx in syn_txns:
            db.add(
                Transaction(
                    user_id=user_id,
                    sender_upi_id="kavyaml@kavachupi",
                    recipient_upi_id=tx["recipient_upi_id"],
                    recipient_name=tx["recipient_name"],
                    amount=tx["amount"],
                    status="completed",
                    pin_verified=True,
                    created_at=tx["created_at"],
                )
            )
        db.commit()
    finally:
        db.close()

    # Build profile via Module 2 API
    build_res = client.post(
        "/api/v1/behaviour/profile/build",
        headers=_auth_headers(token),
        json={"include_synthetic_if_empty": False},
    )
    assert build_res.status_code == 201, build_res.text
    prof = build_res.json()
    assert prof["transaction_count"] == 25
    assert prof["model_mode"] == "isolation_forest_hybrid"

    # Get profile
    get_res = client.get("/api/v1/behaviour/profile", headers=_auth_headers(token))
    assert get_res.status_code == 200
    assert get_res.json()["user_id"] == user_id

    # Analyze a suspicious candidate transaction
    last_ts = syn_txns[-1]["created_at"]
    analyze_res = client.post(
        "/api/v1/behaviour/analyze",
        headers=_auth_headers(token),
        json={
            "recipient_upi_id": "suspicious.acct@kavachupi",
            "recipient_name": "Suspicious Acct",
            "amount": 22000.00,
            "timestamp": (last_ts + timedelta(days=2)).replace(hour=3, minute=5).isoformat(),
        },
    )
    assert analyze_res.status_code == 201, analyze_res.text
    assessment = analyze_res.json()
    assert assessment["risk_score"] >= 50.0
    assert assessment["risk_category"] in ("High", "Critical")
    assert len(assessment["anomalies"]) >= 2
    assert assessment["recommended_action"]

    # Retrieve risk history
    hist_res = client.get("/api/v1/behaviour/risk-history", headers=_auth_headers(token))
    assert hist_res.status_code == 200
    assert len(hist_res.json()) == 1

    # Update profile
    upd_res = client.put("/api/v1/behaviour/profile/update", headers=_auth_headers(token))
    assert upd_res.status_code == 200
    assert upd_res.json()["transaction_count"] == 25
