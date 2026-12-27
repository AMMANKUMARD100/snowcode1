"""Comprehensive pytest suite for KavachUPI Module 3: Intelligent Transaction Security."""

from datetime import datetime, timedelta, timezone
import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
os.environ["DATABASE_URL"] = "sqlite:///./test_kavachupi_m3.db"

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.ml.synthetic_data import generate_normal_history  # noqa: E402
from app.models import LimitChangeRequest, MockUpiAccount, SecuredTransaction, Transaction  # noqa: E402
from app.security_engine.state_machine import InvalidStateTransitionError, TransactionState, transition_state  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if os.path.exists("test_kavachupi_m3.db"):
        os.remove("test_kavachupi_m3.db")


client = TestClient(app)


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _register_and_seed_user(email: str, phone: str):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Rohan Kulkarni",
            "email": email,
            "phone": phone,
            "password": "StrongPassword123!",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    user_id = reg.json()["user"]["id"]

    # Configure Demo Authorization PIN
    client.post("/api/v1/security/demo-pin", headers=_auth(token), json={"pin": "4321"})

    # Increase mock balance & limits for testing tiered > ₹20,000 scenarios
    db = SessionLocal()
    try:
        acc = db.query(MockUpiAccount).filter(MockUpiAccount.user_id == user_id).first()
        acc.balance = 150000.00
        syn = generate_normal_history(count=25, seed=77)
        for tx in syn:
            db.add(
                Transaction(
                    user_id=user_id,
                    sender_upi_id=acc.upi_id,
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

    client.put(
        "/api/v1/security/limits",
        headers=_auth(token),
        json={
            "daytime_limit": 80000.00,
            "nighttime_limit": 40000.00,
            "max_single_transaction": 50000.00,
            "known_contact_limit": 50000.00,
            "unknown_contact_limit": 35000.00,
            "daytime_start_hour": 6,
            "daytime_end_hour": 22,
        },
    )
    client.post(
        "/api/v1/recipients",
        headers=_auth(token),
        json={"name": "Priya Sharma", "upi_id": "priya@kavachupi", "is_trusted": True},
    )
    client.post(
        "/api/v1/behaviour/profile/build",
        headers=_auth(token),
        json={"include_synthetic_if_empty": False},
    )
    return token, user_id


def test_module3_risk_tiers_biller_delay_hold_velocity_and_limits():
    token, user_id = _register_and_seed_user("rohan.m3@example.com", "9123456789")
    now_day = datetime(2026, 12, 22, 14, 0, 0, tzinfo=timezone.utc)

    # 1. Verified biller allowlist exception (immediate auth without delay even > ₹20k)
    billers = client.get("/api/v1/tx-security/billers", headers=_auth(token))
    assert billers.status_code == 200
    assert any(b["upi_id"] == "bescom.bills@kavachupi" for b in billers.json())

    biller_init = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(token),
        json={
            "recipient_upi_id": "bescom.bills@kavachupi",
            "amount": 21000.00,
            "note": "Electricity bill",
            "timestamp": now_day.isoformat(),
        },
    )
    assert biller_init.status_code == 201, biller_init.text
    b_data = biller_init.json()
    assert b_data["is_verified_biller"] is True
    assert b_data["state"] == "AUTHENTICATION_REQUIRED"
    assert b_data["requires_otp"] is False

    b_approve = client.post(
        f"/api/v1/tx-security/{b_data['id']}/verify",
        headers=_auth(token),
        json={"demo_pin": "4321"},
    )
    assert b_approve.status_code == 200
    assert b_approve.json()["state"] == "APPROVED"

    # 2. Low-risk transaction to trusted recipient
    low_init = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(token),
        json={
            "recipient_upi_id": "priya@kavachupi",
            "amount": 600.00,
            "timestamp": (now_day + timedelta(hours=2)).isoformat(),
        },
    )
    assert low_init.status_code == 201
    low_data = low_init.json()
    assert low_data["risk_category"] == "Low"
    assert low_data["state"] == "AUTHENTICATION_REQUIRED"
    assert low_data["requires_extra_confirmation"] is False

    low_ok = client.post(
        f"/api/v1/tx-security/{low_data['id']}/verify",
        headers=_auth(token),
        json={"demo_pin": "4321"},
    )
    assert low_ok.status_code == 200
    assert low_ok.json()["state"] == "APPROVED"
    assert len(low_ok.json()["audit_trail"]) >= 4

    # 3. Critical-risk transaction (large spike + odd hour + new recipient -> ON_HOLD + OTP)
    crit_init = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(token),
        json={
            "recipient_upi_id": "unknown.scam99@kavachupi",
            "amount": 29000.00,
            "note": "Urgent",
            "timestamp": (now_day + timedelta(days=1)).replace(hour=2, minute=30).isoformat(),
        },
    )
    assert crit_init.status_code == 201, crit_init.text
    crit = crit_init.json()
    assert crit["risk_category"] == "Critical"
    assert crit["state"] == "ON_HOLD"
    assert crit["requires_otp"] is True
    assert crit["demo_otp_preview"] is not None
    assert "no real bank funds" in crit["hold_reason"].lower()

    # Cancel critical transaction
    cancel_res = client.post(f"/api/v1/tx-security/{crit['id']}/cancel", headers=_auth(token))
    assert cancel_res.status_code == 200
    assert cancel_res.json()["state"] == "CANCELLED"

    # 4. Over-limit transaction without override -> REJECTED
    over_res = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(token),
        json={
            "recipient_upi_id": "priya@kavachupi",
            "amount": 60000.00,
            "request_limit_override": False,
        },
    )
    assert over_res.status_code == 201
    assert over_res.json()["state"] == "REJECTED"

    # 5. Velocity detection (3 rapid split payments to new recipients)
    t_vel = datetime(2026, 12, 24, 15, 0, 0, tzinfo=timezone.utc)
    v1 = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(token),
        json={"recipient_upi_id": "split1@kavachupi", "amount": 9000.00, "timestamp": t_vel.isoformat()},
    )
    v2 = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(token),
        json={"recipient_upi_id": "split2@kavachupi", "amount": 9000.00, "timestamp": (t_vel + timedelta(minutes=2)).isoformat()},
    )
    v3 = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(token),
        json={"recipient_upi_id": "split3@kavachupi", "amount": 9000.00, "timestamp": (t_vel + timedelta(minutes=4)).isoformat()},
    )
    assert v1.status_code == 201 and v2.status_code == 201 and v3.status_code == 201
    assert len(v3.json()["velocity_flags"]) >= 1

    # 6. Limit increase requires confirmation + cooling-off delay
    inc_no_confirm = client.post(
        "/api/v1/tx-security/limits/request-increase",
        headers=_auth(token),
        json={
            "requested_daytime_limit": 120000.00,
            "requested_nighttime_limit": 50000.00,
            "requested_max_single": 70000.00,
            "confirmed_by_user": False,
        },
    )
    assert inc_no_confirm.status_code == 400

    inc_ok = client.post(
        "/api/v1/tx-security/limits/request-increase",
        headers=_auth(token),
        json={
            "requested_daytime_limit": 120000.00,
            "requested_nighttime_limit": 50000.00,
            "requested_max_single": 70000.00,
            "confirmed_by_user": True,
        },
    )
    assert inc_ok.status_code == 201
    req_id = inc_ok.json()["id"]

    # Applying immediately fails due to cooling-off period
    apply_early = client.post(f"/api/v1/tx-security/limits/apply/{req_id}", headers=_auth(token))
    assert apply_early.status_code == 409

    # Fast-forward cooling_off_until in DB to verify apply succeeds after cooling-off
    db = SessionLocal()
    try:
        r = db.query(LimitChangeRequest).filter(LimitChangeRequest.id == req_id).first()
        r.cooling_off_until = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    apply_after = client.post(f"/api/v1/tx-security/limits/apply/{req_id}", headers=_auth(token))
    assert apply_after.status_code == 200
    assert apply_after.json()["status"] == "APPLIED"


def test_state_machine_rejects_illegal_transition():
    db = SessionLocal()
    try:
        txn = SecuredTransaction(
            user_id="dummy-user",
            sender_upi_id="a@kavachupi",
            recipient_upi_id="b@kavachupi",
            recipient_name="B",
            amount=100.00,
            state=TransactionState.APPROVED.value,
        )
        with pytest.raises(InvalidStateTransitionError):
            transition_state(db, txn, TransactionState.INITIATED, reason="Illegal rollback")
    finally:
        db.close()
