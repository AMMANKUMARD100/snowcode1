"""End-to-end integration tests for KavachUPI Modules 1-5 (all 8 realistic scenarios)."""

from datetime import datetime, timedelta, timezone
import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
os.environ["DATABASE_URL"] = "sqlite:///./test_kavachupi_e2e.db"

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.ml.synthetic_data import generate_normal_history  # noqa: E402
from app.models import MockUpiAccount, Transaction, User  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if os.path.exists("test_kavachupi_e2e.db"):
        os.remove("test_kavachupi_e2e.db")


client = TestClient(app)


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_end_to_end_all_8_scenarios_and_admin_rbac():
    # Register regular user
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Ananya Rao",
            "email": "ananya.e2e@example.com",
            "phone": "9811223344",
            "password": "StrongPassword123!",
        },
    )
    assert reg.status_code == 201
    user_token = reg.json()["access_token"]
    user_id = reg.json()["user"]["id"]

    # Register admin user and promote role directly in DB
    admin_reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Kavach Admin",
            "email": "admin.e2e@example.com",
            "phone": "9899887766",
            "password": "AdminPassword123!",
        },
    )
    assert admin_reg.status_code == 201
    admin_token = admin_reg.json()["access_token"]
    admin_id = admin_reg.json()["user"]["id"]

    db = SessionLocal()
    try:
        adm = db.query(User).filter(User.id == admin_id).first()
        adm.role = "admin"
        acc = db.query(MockUpiAccount).filter(MockUpiAccount.user_id == user_id).first()
        acc.balance = 200000.00
        syn = generate_normal_history(count=30, seed=55)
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

    # Configure Demo PIN, limits, trusted recipient, and build Module 2 profile
    client.post("/api/v1/security/demo-pin", headers=_auth(user_token), json={"pin": "2468"})
    client.put(
        "/api/v1/security/limits",
        headers=_auth(user_token),
        json={
            "daytime_limit": 100000.00,
            "nighttime_limit": 50000.00,
            "max_single_transaction": 50000.00,
            "known_contact_limit": 50000.00,
            "unknown_contact_limit": 35000.00,
            "daytime_start_hour": 6,
            "daytime_end_hour": 22,
        },
    )
    client.post(
        "/api/v1/recipients",
        headers=_auth(user_token),
        json={"name": "Priya Sharma", "upi_id": "priya@kavachupi", "is_trusted": True},
    )
    client.post(
        "/api/v1/behaviour/profile/build",
        headers=_auth(user_token),
        json={"include_synthetic_if_empty": False},
    )

    t0 = datetime(2026, 12, 25, 13, 0, 0, tzinfo=timezone.utc)

    # Scenario 1: Normal payment to trusted recipient
    s1 = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(user_token),
        json={"recipient_upi_id": "priya@kavachupi", "amount": 500.00, "timestamp": t0.isoformat()},
    )
    assert s1.status_code == 201
    assert s1.json()["risk_category"] == "Low"
    s1_ok = client.post(
        f"/api/v1/tx-security/{s1.json()['id']}/verify",
        headers=_auth(user_token),
        json={"demo_pin": "2468"},
    )
    assert s1_ok.status_code == 200 and s1_ok.json()["state"] == "APPROVED"

    # Scenario 2: First-time recipient payment
    s2 = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(user_token),
        json={"recipient_upi_id": "new.vendor@kavachupi", "amount": 1800.00, "timestamp": (t0 + timedelta(hours=3)).isoformat()},
    )
    assert s2.status_code == 201
    assert any(e["code"] == "FIRST_TIME_RECIPIENT" for e in s2.json()["risk_explanations"])

    # Scenario 3: Unusual late-night transaction
    s3 = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(user_token),
        json={"recipient_upi_id": "night.owl@kavachupi", "amount": 3500.00, "timestamp": (t0 + timedelta(days=1)).replace(hour=2, minute=20).isoformat()},
    )
    assert s3.status_code == 201
    assert any(e["code"] == "UNUSUAL_HOUR" for e in s3.json()["risk_explanations"])

    # Scenario 4: Sudden high-value transaction
    s4 = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(user_token),
        json={"recipient_upi_id": "big.transfer@kavachupi", "amount": 26000.00, "timestamp": (t0 + timedelta(days=2)).replace(hour=14, minute=0).isoformat()},
    )
    assert s4.status_code == 201
    assert s4.json()["state"] in ("DELAYED", "ON_HOLD")

    # Scenario 5: Multiple small transactions within minutes (velocity)
    tv = t0 + timedelta(days=3)
    client.post("/api/v1/tx-security/initiate", headers=_auth(user_token), json={"recipient_upi_id": "v1@kavachupi", "amount": 1200.00, "timestamp": tv.isoformat()})
    client.post("/api/v1/tx-security/initiate", headers=_auth(user_token), json={"recipient_upi_id": "v2@kavachupi", "amount": 1200.00, "timestamp": (tv + timedelta(minutes=2)).isoformat()})
    s5 = client.post("/api/v1/tx-security/initiate", headers=_auth(user_token), json={"recipient_upi_id": "v3@kavachupi", "amount": 1200.00, "timestamp": (tv + timedelta(minutes=4)).isoformat()})
    assert s5.status_code == 201
    assert len(s5.json()["velocity_flags"]) >= 1

    # Scenario 6: Suspicious scam message followed by payment
    scam = client.post(
        "/api/v1/threats/scan-message",
        headers=_auth(user_token),
        json={"message": "URGENT digital arrest! Download AnyDesk and share your OTP immediately."},
    )
    assert scam.status_code == 200
    assert scam.json()["risk_classification"] in ("High", "Critical")

    # Scenario 7: High-risk transaction requiring a simulated hold
    s7 = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(user_token),
        json={"recipient_upi_id": "scam.hold@kavachupi", "amount": 28000.00, "timestamp": (t0 + timedelta(days=4)).replace(hour=3, minute=0).isoformat()},
    )
    assert s7.status_code == 201
    assert s7.json()["state"] == "ON_HOLD"

    # Scenario 8: User cancellation of pending transaction directly from alert
    alerts = client.get("/api/v1/alerts", headers=_auth(user_token)).json()
    cancelable = next(a for a in alerts if a["secured_transaction_id"] == s7.json()["id"] and a["can_cancel"])
    c_res = client.post(f"/api/v1/tx-security/{cancelable['secured_transaction_id']}/cancel", headers=_auth(user_token))
    assert c_res.status_code == 200
    assert c_res.json()["state"] == "CANCELLED"

    # Golden Hour report preparation
    rep = client.post(
        "/api/v1/recovery/report",
        headers=_auth(user_token),
        json={
            "transaction_ref_id": s7.json()["id"],
            "recipient_upi_id": "scam.hold@kavachupi",
            "recipient_name": "Scam Hold",
            "amount": 28000.00,
            "transaction_timestamp": datetime.now(timezone.utc).isoformat(),
            "description": "Urgent digital arrest scam attempt after AnyDesk message.",
            "user_approved": True,
        },
    )
    assert rep.status_code == 201
    assert rep.json()["helpline"] == "1930"
    assert "cybercrime.gov.in" in rep.json()["portal_url"]

    # Simulated account freeze blocks new transactions
    fr = client.post("/api/v1/recovery/freeze", headers=_auth(user_token), json={"freeze": True})
    assert fr.status_code == 200 and fr.json()["is_frozen"] is True
    blocked = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(user_token),
        json={"recipient_upi_id": "priya@kavachupi", "amount": 100.00},
    )
    assert blocked.status_code == 403

    # User analytics overview
    ov = client.get("/api/v1/analytics/overview", headers=_auth(user_token))
    assert ov.status_code == 200
    assert ov.json()["suspicious_transactions"] >= 1

    # RBAC: normal user denied admin dashboard; admin allowed (and no passwords/PINs/OTPs leaked)
    deny = client.get("/api/v1/admin/dashboard", headers=_auth(user_token))
    assert deny.status_code == 403

    adm_dash = client.get("/api/v1/admin/dashboard", headers=_auth(admin_token))
    assert adm_dash.status_code == 200
    assert "password_hash" not in adm_dash.text
    assert "demo_pin_hash" not in adm_dash.text
    assert "demo_otp_hash" not in adm_dash.text
    assert adm_dash.json()["total_reports"] == 1
    assert adm_dash.json()["total_alerts"] >= 2
