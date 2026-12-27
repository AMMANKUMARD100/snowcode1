"""Comprehensive pytest suite for KavachUPI Module 4: Scam & Device Threat Detection."""

import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
os.environ["DATABASE_URL"] = "sqlite:///./test_kavachupi_m4.db"

from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if os.path.exists("test_kavachupi_m4.db"):
        os.remove("test_kavachupi_m4.db")


client = TestClient(app)


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_module4_scam_detection_signals_training_and_module3_integration():
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Meera Iyer",
            "email": "meera.m4@example.com",
            "phone": "9001122334",
            "password": "StrongPassword123!",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]

    # 1. Scan a high-risk scam message containing OTP-like digits (must redact digits)
    scam_res = client.post(
        "/api/v1/threats/scan-message",
        headers=_auth(token),
        json={
            "message": "URGENT: Digital arrest notice! Stay on the call, do not tell anyone, download AnyDesk and share your OTP 482910 immediately."
        },
    )
    assert scam_res.status_code == 200
    s_data = scam_res.json()
    assert s_data["scam_probability"] >= 70.0
    assert s_data["risk_classification"] in ("High", "Critical")
    assert "482910" not in s_data["redacted_preview"]
    assert len(s_data["suspicious_phrases"]) >= 3
    cats = {c["category"] for c in s_data["detected_categories"]}
    assert "REMOTE_ACCESS_APP" in cats
    assert "ARREST_OR_BLOCK_THREAT" in cats
    assert "OTP_OR_PIN_REQUEST" in cats

    # 2. Scan a benign message
    safe_res = client.post(
        "/api/v1/threats/scan-message",
        headers=_auth(token),
        json={"message": "Hey, thanks for sending the dinner split. Are we meeting tomorrow for lunch?"},
    )
    assert safe_res.status_code == 200
    assert safe_res.json()["risk_classification"] == "Low"

    # 3. Verify recent_scam_message_warning flag was turned on automatically
    sig_res = client.get("/api/v1/threats/signals", headers=_auth(token))
    assert sig_res.status_code == 200
    assert sig_res.json()["recent_scam_message_warning"] is True
    assert sig_res.json()["active_risk_boost"] > 0

    # 4. Update manual web safety toggles (active call + screen sharing)
    upd_res = client.put(
        "/api/v1/threats/signals",
        headers=_auth(token),
        json={
            "on_active_call": True,
            "screen_sharing_active": True,
            "unexpected_otp_alert": True,
            "source": "web_manual_toggle",
        },
    )
    assert upd_res.status_code == 200
    u_data = upd_res.json()
    assert u_data["on_active_call"] is True
    assert u_data["screen_sharing_active"] is True
    assert u_data["active_risk_boost"] == 45.0  # capped at 45

    # 5. Verify Module 3 elevates transaction risk when Module 4 threats are active
    txn_res = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(token),
        json={
            "recipient_upi_id": "unknown.scammer@kavachupi",
            "amount": 5000.00,
        },
    )
    assert txn_res.status_code == 201
    t_data = txn_res.json()
    assert t_data["risk_score"] >= 50.0
    assert any(e["code"] == "MODULE4_THREAT_SIGNAL" for e in t_data["risk_explanations"])

    # 6. Scam awareness training practice mode
    scen_res = client.get("/api/v1/threats/training/scenarios", headers=_auth(token))
    assert scen_res.status_code == 200
    assert len(scen_res.json()) >= 4

    sub_ok = client.post(
        "/api/v1/threats/training/submit",
        headers=_auth(token),
        json={"scenario_id": "scam-1", "user_marked_suspicious": True},
    )
    assert sub_ok.status_code == 200
    assert sub_ok.json()["correct"] is True
    assert sub_ok.json()["score"] == 100
