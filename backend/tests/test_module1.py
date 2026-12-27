"""Comprehensive pytest suite for KavachUPI Module 1."""

import os
import sys

import pytest
from fastapi.testclient import TestClient

# Ensure backend root is importable
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

os.environ["DATABASE_URL"] = "sqlite:///./test_kavachupi.db"

from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if os.path.exists("test_kavachupi.db"):
        os.remove("test_kavachupi.db")


client = TestClient(app)


def _auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_full_module1_flow():
    # 1. Register user
    reg_res = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Arjun Mehta",
            "email": "arjun@example.com",
            "phone": "9876543210",
            "password": "StrongPassword123!",
            "device_name": "Arjun Laptop",
        },
    )
    assert reg_res.status_code == 201, reg_res.text
    reg_data = reg_res.json()
    token = reg_data["access_token"]
    assert reg_data["user"]["email"] == "arjun@example.com"
    assert reg_data["user"]["has_demo_pin"] is False
    assert "password_hash" not in reg_data["user"]

    # 2. Dashboard summary
    dash_res = client.get("/api/v1/profile/dashboard", headers=_auth_headers(token))
    assert dash_res.status_code == 200
    dash = dash_res.json()
    assert dash["upi_accounts_count"] == 1
    assert float(dash["total_balance"]) == 25000.00
    assert dash["trusted_devices_count"] == 1

    # 3. Create additional Mock UPI Account
    upi_res = client.post(
        "/api/v1/profile/upi-accounts",
        headers=_auth_headers(token),
        json={
            "upi_id": "arjun.savings@kavachupi",
            "bank_name": "Kavach Savings Demo",
            "initial_balance": 10000.00,
            "is_primary": False,
        },
    )
    assert upi_res.status_code == 201
    assert upi_res.json()["upi_id"] == "arjun.savings@kavachupi"

    # 4. Recipients: Add, Edit, Toggle Trust, Delete
    rec_res = client.post(
        "/api/v1/recipients",
        headers=_auth_headers(token),
        json={
            "name": "Priya Sharma",
            "upi_id": "priya@kavachupi",
            "nickname": "Sister",
            "is_trusted": False,
        },
    )
    assert rec_res.status_code == 201
    rec_id = rec_res.json()["id"]

    trust_res = client.patch(f"/api/v1/recipients/{rec_id}/trust", headers=_auth_headers(token))
    assert trust_res.status_code == 200
    assert trust_res.json()["is_trusted"] is True

    edit_res = client.put(
        f"/api/v1/recipients/{rec_id}",
        headers=_auth_headers(token),
        json={"nickname": "Priya Didi"},
    )
    assert edit_res.status_code == 200
    assert edit_res.json()["nickname"] == "Priya Didi"

    # 5. Demo Authorization PIN: Set & Verify (never exposed)
    pin_set = client.post(
        "/api/v1/security/demo-pin",
        headers=_auth_headers(token),
        json={"pin": "2468"},
    )
    assert pin_set.status_code == 200
    assert pin_set.json()["has_demo_pin"] is True
    assert "2468" not in pin_set.text

    pin_bad = client.post(
        "/api/v1/security/demo-pin/verify",
        headers=_auth_headers(token),
        json={"pin": "9999"},
    )
    assert pin_bad.status_code == 401

    pin_ok = client.post(
        "/api/v1/security/demo-pin/verify",
        headers=_auth_headers(token),
        json={"pin": "2468"},
    )
    assert pin_ok.status_code == 200
    assert pin_ok.json()["verified"] is True

    # 6. Transaction Limits (including separate known vs unknown contact limits)
    lim_res = client.put(
        "/api/v1/security/limits",
        headers=_auth_headers(token),
        json={
            "daytime_limit": 30000.00,
            "nighttime_limit": 5000.00,
            "max_single_transaction": 4000.00,
            "known_contact_limit": 10000.00,
            "unknown_contact_limit": 1000.00,
            "daytime_start_hour": 6,
            "daytime_end_hour": 22,
        },
    )
    assert lim_res.status_code == 200
    assert float(lim_res.json()["max_single_transaction"]) == 4000.00
    assert float(lim_res.json()["known_contact_limit"]) == 10000.00
    assert float(lim_res.json()["unknown_contact_limit"]) == 1000.00

    # Payment to unknown recipient exceeding unknown_contact_limit (₹1,000) fails
    unknown_fail = client.post(
        "/api/v1/transactions/simulate",
        headers=_auth_headers(token),
        json={
            "recipient_upi_id": "stranger@kavachupi",
            "amount": 1500.00,
            "note": "Over unknown limit",
            "demo_pin": "2468",
        },
    )
    assert unknown_fail.status_code == 400
    assert "unknown" in unknown_fail.json()["detail"].lower()

    # 7. Simulated Transaction: Exceeding single limit fails
    txn_fail = client.post(
        "/api/v1/transactions/simulate",
        headers=_auth_headers(token),
        json={
            "recipient_upi_id": "priya@kavachupi",
            "amount": 4500.00,
            "note": "Too high",
            "demo_pin": "2468",
        },
    )
    assert txn_fail.status_code == 400

    # Valid simulated transaction succeeds
    txn_ok = client.post(
        "/api/v1/transactions/simulate",
        headers=_auth_headers(token),
        json={
            "recipient_upi_id": "priya@kavachupi",
            "amount": 1500.00,
            "note": "Dinner split",
            "demo_pin": "2468",
        },
    )
    assert txn_ok.status_code == 201
    assert txn_ok.json()["status"] == "completed"
    assert txn_ok.json()["pin_verified"] is True

    # 8. Trusted Devices
    dev_res = client.post(
        "/api/v1/security/devices",
        headers=_auth_headers(token),
        json={"device_name": "Arjun Pixel 9", "device_type": "mobile", "is_trusted": True},
    )
    assert dev_res.status_code == 201
    dev_id = dev_res.json()["id"]

    dev_toggle = client.patch(f"/api/v1/security/devices/{dev_id}/trust", headers=_auth_headers(token))
    assert dev_toggle.status_code == 200
    assert dev_toggle.json()["is_trusted"] is False

    # 9. Security Activity Logs
    act_res = client.get("/api/v1/security/activity", headers=_auth_headers(token))
    assert act_res.status_code == 200
    assert len(act_res.json()) >= 5
    # Ensure PIN is never leaked in logs
    assert "2468" not in act_res.text

    # 10. Logout revokes session
    logout_res = client.post("/api/v1/auth/logout", headers=_auth_headers(token))
    assert logout_res.status_code == 200

    after_logout = client.get("/api/v1/profile/me", headers=_auth_headers(token))
    assert after_logout.status_code == 401
