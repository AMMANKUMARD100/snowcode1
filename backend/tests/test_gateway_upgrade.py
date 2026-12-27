"""Tests for Protected Pay KNOWN vs UNKNOWN Recipient Limit decision logic."""

from datetime import datetime, timedelta, timezone
import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
os.environ["DATABASE_URL"] = "sqlite:///./test_kavachupi_gateway.db"

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.gateway.bill_verifier import validate_gstin_checksum  # noqa: E402
from app.main import app  # noqa: E402
from app.models import GatewayPayment, MockUpiAccount, Transaction, User  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if os.path.exists("test_kavachupi_gateway.db"):
        os.remove("test_kavachupi_gateway.db")


client = TestClient(app)


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _age_recent_payments(sender_id: str, minutes: int = 45):
    """Push prior payments outside the 30-min velocity window for isolated scenario testing."""
    db = SessionLocal()
    try:
        old_ts = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        for gp in db.query(GatewayPayment).filter(GatewayPayment.sender_id == sender_id).all():
            gp.created_at = old_ts
        for tx in db.query(Transaction).filter(Transaction.user_id == sender_id).all():
            tx.created_at = old_ts
        db.commit()
    finally:
        db.close()


def _get_balance(user_id: str) -> float:
    db = SessionLocal()
    try:
        return float(db.query(MockUpiAccount).filter(MockUpiAccount.user_id == user_id).first().balance)
    finally:
        db.close()


def test_gstin_checksum_helper():
    charset = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    prefix = "27AAPFU0939F1Z"
    factor = 2
    total = 0
    for ch in prefix:
        prod = charset.index(ch) * factor
        total += (prod // 36) + (prod % 36)
        factor = 1 if factor == 2 else 2
    valid = prefix + charset[(36 - (total % 36)) % 36]
    assert validate_gstin_checksum(valid) is True
    assert validate_gstin_checksum("INVALID") is False


def test_known_vs_unknown_recipient_existing_limits():
    s_reg = client.post("/api/v1/auth/register", json={"full_name": "Arjun Sender", "email": "s.ku@example.com", "phone": "9000000001", "password": "StrongPassword123!"})
    r_known_reg = client.post("/api/v1/auth/register", json={"full_name": "Priya Known", "email": "rk.ku@example.com", "phone": "9000000002", "password": "StrongPassword123!"})
    r_unknown_reg = client.post("/api/v1/auth/register", json={"full_name": "Vikram Unknown", "email": "ru.ku@example.com", "phone": "9000000003", "password": "StrongPassword123!"})
    adm_reg = client.post("/api/v1/auth/register", json={"full_name": "KU Admin", "email": "a.ku@example.com", "phone": "9000000009", "password": "AdminPassword123!"})

    s_tok, s_id = s_reg.json()["access_token"], s_reg.json()["user"]["id"]
    rk_tok, rk_id = r_known_reg.json()["access_token"], r_known_reg.json()["user"]["id"]
    adm_tok, adm_id = adm_reg.json()["access_token"], adm_reg.json()["user"]["id"]

    db = SessionLocal()
    try:
        db.query(MockUpiAccount).filter(MockUpiAccount.user_id == s_id).first().balance = 300000.00
        db.query(User).filter(User.id == adm_id).first().role = "admin"
        db.commit()
    finally:
        db.close()

    client.post("/api/v1/security/demo-pin", headers=_auth(s_tok), json={"pin": "2468"})

    # Save Priya as KNOWN contact
    priya_upi = client.get("/api/v1/profile/upi-accounts", headers=_auth(rk_tok)).json()[0]["upi_id"]
    client.post("/api/v1/recipients", headers=_auth(s_tok), json={"name": "Priya Saved", "upi_id": priya_upi, "is_trusted": True})

    # Configure non-default limits to prove nothing is hardcoded:
    # Known Recipient Limit = 14000, Unknown Recipient Limit = 7500
    # Daytime Limit = 9000, Night-time Limit = 2500
    client.put(
        "/api/v1/security/limits",
        headers=_auth(s_tok),
        json={
            "daytime_limit": 9000,
            "nighttime_limit": 2500,
            "daily_limit": 250000,
            "max_single_transaction": 50000,
            "known_contact_limit": 14000,
            "unknown_contact_limit": 7500,
            "daytime_start_hour": 0,
            "daytime_end_hour": 23,
        },
    )

    # Check lookup classifications
    assert client.get("/api/v1/gateway/lookup?phone=9000000002", headers=_auth(s_tok)).json()["recipient_classification"] == "KNOWN"
    assert client.get("/api/v1/gateway/lookup?phone=9000000003", headers=_auth(s_tok)).json()["recipient_classification"] == "UNKNOWN"
    unreg = client.get("/api/v1/gateway/lookup?phone=9999999999", headers=_auth(s_tok)).json()
    assert unreg["recipient_classification"] == "UNREGISTERED" and unreg["registered"] is False

    # 8. Unregistered recipient -> Rejected
    assert client.post("/api/v1/gateway/payments/initiate", headers=_auth(s_tok), json={"recipient_phone": "9999999999", "amount": 500, "demo_pin": "2468", "idempotency_key": "ku-unreg"}).status_code == 404

    # 1. Known recipient BELOW Known Limit (12000 < 14000, even though > unknown 7500 & > daytime 9000!) -> IMMEDIATE
    k_below = client.post("/api/v1/gateway/payments/initiate", headers=_auth(s_tok), json={"recipient_phone": "9000000002", "amount": 12000, "demo_pin": "2468", "idempotency_key": "ku-k-below"})
    assert k_below.status_code == 201 and k_below.json()["gateway_mode"] == "IMMEDIATE" and k_below.json()["status"] == "COMPLETED"
    _age_recent_payments(s_id)

    # 2. Known recipient EQUAL to Known Limit (14000 == 14000) -> IMMEDIATE
    k_eq = client.post("/api/v1/gateway/payments/initiate", headers=_auth(s_tok), json={"recipient_phone": "9000000002", "amount": 14000, "demo_pin": "2468", "idempotency_key": "ku-k-eq"})
    assert k_eq.status_code == 201 and k_eq.json()["gateway_mode"] == "IMMEDIATE" and k_eq.json()["status"] == "COMPLETED"
    _age_recent_payments(s_id)

    # 3. Known recipient ABOVE Known Limit (14001 > 14000) -> ONE_HOUR_GATEWAY
    b_rk = _get_balance(rk_id)
    k_above = client.post("/api/v1/gateway/payments/initiate", headers=_auth(s_tok), json={"recipient_phone": "9000000002", "amount": 14001, "demo_pin": "2468", "idempotency_key": "ku-k-above"})
    assert k_above.status_code == 201 and k_above.json()["gateway_mode"] == "ONE_HOUR_GATEWAY" and k_above.json()["status"] == "PENDING_RELEASE"
    assert _get_balance(rk_id) == b_rk
    _age_recent_payments(s_id)

    # 4. Unknown recipient BELOW daytime applicable limit (min(7500, 9000) = 7500; send 6000) -> IMMEDIATE
    u_day_below = client.post("/api/v1/gateway/payments/initiate", headers=_auth(s_tok), json={"recipient_phone": "9000000003", "amount": 6000, "demo_pin": "2468", "idempotency_key": "ku-u-day-below"})
    assert u_day_below.status_code == 201 and u_day_below.json()["gateway_mode"] == "IMMEDIATE" and u_day_below.json()["status"] == "COMPLETED"
    _age_recent_payments(s_id)

    # 5. Unknown recipient ABOVE daytime applicable limit (8000 > min(7500, 9000)) -> ONE_HOUR_GATEWAY
    u_day_above = client.post("/api/v1/gateway/payments/initiate", headers=_auth(s_tok), json={"recipient_phone": "9000000003", "amount": 8000, "demo_pin": "2468", "idempotency_key": "ku-u-day-above"})
    assert u_day_above.status_code == 201 and u_day_above.json()["gateway_mode"] == "ONE_HOUR_GATEWAY" and u_day_above.json()["status"] == "PENDING_RELEASE"
    _age_recent_payments(s_id)

    # Switch CURRENT server local hour to NIGHT-TIME (nighttime_limit=2500 < unknown_contact_limit=7500)
    cur_h = datetime.now().hour
    other_h = (cur_h + 12) % 24
    client.put(
        "/api/v1/security/limits",
        headers=_auth(s_tok),
        json={
            "daytime_limit": 9000,
            "nighttime_limit": 2500,
            "daily_limit": 250000,
            "max_single_transaction": 50000,
            "known_contact_limit": 14000,
            "unknown_contact_limit": 7500,
            "daytime_start_hour": other_h,
            "daytime_end_hour": (other_h + 1) % 24,
        },
    )

    # 6. Unknown recipient BELOW night-time limit (2000 <= 2500) -> IMMEDIATE
    u_night_below = client.post("/api/v1/gateway/payments/initiate", headers=_auth(s_tok), json={"recipient_phone": "9000000003", "amount": 2000, "demo_pin": "2468", "idempotency_key": "ku-u-night-below"})
    assert u_night_below.status_code == 201 and u_night_below.json()["gateway_mode"] == "IMMEDIATE" and u_night_below.json()["status"] == "COMPLETED"
    _age_recent_payments(s_id)

    # 7. Unknown recipient ABOVE night-time limit (3000 > 2500) -> ONE_HOUR_GATEWAY -> Complaint auto-reverses & refunds sender
    b_s_pre = _get_balance(s_id)
    u_night_above = client.post("/api/v1/gateway/payments/initiate", headers=_auth(s_tok), json={"recipient_phone": "9000000003", "amount": 3000, "demo_pin": "2468", "idempotency_key": "ku-u-night-above"})
    assert u_night_above.status_code == 201 and u_night_above.json()["gateway_mode"] == "ONE_HOUR_GATEWAY" and u_night_above.json()["status"] == "PENDING_RELEASE"
    assert _get_balance(s_id) == b_s_pre - 3000

    comp = client.post(f"/api/v1/gateway/payments/{u_night_above.json()['id']}/complaint", headers=_auth(s_tok), json={"category": "Scam", "description": "Unauthorized night transfer."})
    assert comp.status_code == 201
    assert comp.json()["status"] == "REVERSED"
    assert comp.json()["reversal"] is not None
    assert comp.json()["reversal"]["amount"] == 3000.0
    assert _get_balance(s_id) == b_s_pre

    # Duplicate complaint submission is idempotent (NO second refund!)
    comp_dup = client.post(f"/api/v1/gateway/payments/{u_night_above.json()['id']}/complaint", headers=_auth(s_tok), json={"category": "Scam", "description": "Duplicate attempt."})
    assert comp_dup.status_code == 201
    assert comp_dup.json()["status"] == "REVERSED"
    assert _get_balance(s_id) == b_s_pre

    # Reversing an already COMPLETED payment is rejected (409)
    comp_done = client.post(f"/api/v1/gateway/payments/{k_below.json()['id']}/complaint", headers=_auth(s_tok), json={"category": "Scam", "description": "Too late."})
    assert comp_done.status_code == 409

    # Invalid transaction ID returns 404 with no balance change
    comp_bad = client.post("/api/v1/gateway/payments/does-not-exist/complaint", headers=_auth(s_tok), json={"category": "Scam", "description": "Bad ID."})
    assert comp_bad.status_code == 404
    assert _get_balance(s_id) == b_s_pre


def test_exact_50k_10k_15k_immediate_complaint_refund():
    """Verify exact business rule: 50k sender, 10k recipient, 15k gateway -> complaint -> 50k/10k/0 pending."""
    s_reg = client.post("/api/v1/auth/register", json={"full_name": "Sender 50k", "email": "s50@example.com", "phone": "9100000001", "password": "StrongPassword123!"})
    r_reg = client.post("/api/v1/auth/register", json={"full_name": "Recipient 10k", "email": "r10@example.com", "phone": "9100000002", "password": "StrongPassword123!"})
    s_tok, s_id = s_reg.json()["access_token"], s_reg.json()["user"]["id"]
    r_id = r_reg.json()["user"]["id"]

    db = SessionLocal()
    try:
        db.query(MockUpiAccount).filter(MockUpiAccount.user_id == s_id).first().balance = 50000.00
        db.query(MockUpiAccount).filter(MockUpiAccount.user_id == r_id).first().balance = 10000.00
        db.commit()
    finally:
        db.close()

    client.post("/api/v1/security/demo-pin", headers=_auth(s_tok), json={"pin": "2468"})
    client.put(
        "/api/v1/security/limits",
        headers=_auth(s_tok),
        json={
            "daytime_limit": 20000,
            "nighttime_limit": 10000,
            "daily_limit": 100000,
            "max_single_transaction": 50000,
            "known_contact_limit": 10000,
            "unknown_contact_limit": 10000,
            "daytime_start_hour": 0,
            "daytime_end_hour": 23,
        },
    )

    # Initiate ₹15,000 gateway payment to unsaved registered recipient (> unknown limit ₹10,000)
    pay = client.post(
        "/api/v1/gateway/payments/initiate",
        headers=_auth(s_tok),
        json={"recipient_phone": "9100000002", "amount": 15000, "demo_pin": "2468", "idempotency_key": "exact-15k-gw"},
    )
    assert pay.status_code == 201
    assert pay.json()["gateway_mode"] == "ONE_HOUR_GATEWAY"
    assert pay.json()["status"] == "PENDING_RELEASE"
    assert _get_balance(s_id) == 35000.00
    assert _get_balance(r_id) == 10000.00

    # Sender files fraud complaint -> immediate atomic reversal & refund
    comp = client.post(
        f"/api/v1/gateway/payments/{pay.json()['id']}/complaint",
        headers=_auth(s_tok),
        json={"category": "Suspected Scam / Coercion", "description": "Immediate refund test."},
    )
    assert comp.status_code == 201
    body = comp.json()
    assert body["status"] == "REVERSED"
    assert body["release_at"] is None
    assert body["complaint"]["id"]
    assert body["reversal"]["id"]
    assert body["reversal"]["amount"] == 15000.00
    assert _get_balance(s_id) == 50000.00
    assert _get_balance(r_id) == 10000.00

    # Confirm 0 pending protected funds remain
    db = SessionLocal()
    try:
        pending_count = (
            db.query(GatewayPayment)
            .filter(GatewayPayment.sender_id == s_id, GatewayPayment.status.in_(["PENDING_RELEASE", "COMPLAINT_PENDING"]))
            .count()
        )
        assert pending_count == 0
    finally:
        db.close()

    # Subsequent auto-release check does NOT credit recipient
    rel = client.post("/api/v1/gateway/payments/release-due", headers=_auth(s_tok))
    assert rel.json()["released_count"] == 0
    assert _get_balance(r_id) == 10000.00
