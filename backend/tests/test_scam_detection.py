"""Unit & integration tests for `shravan37/kavach-scam-classifier` integration."""

import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
os.environ["DATABASE_URL"] = "sqlite:///./test_kavachupi_scam_onnx.db"

from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.scam_detection.model_loader import model_loader  # noqa: E402
from app.scam_detection.preprocessing import normalize_message, redact_sensitive_codes  # noqa: E402
from app.scam_detection.scam_rules import analyze_indian_upi_rules  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def setup_test_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if os.path.exists("test_kavachupi_scam_onnx.db"):
        os.remove("test_kavachupi_scam_onnx.db")


client = TestClient(app)


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_preprocessing_validation_and_redaction():
    assert normalize_message("  Hello   world  ") == "Hello world"
    with pytest.raises(ValueError):
        normalize_message("  ")
    with pytest.raises(ValueError):
        normalize_message("a" * 2500, max_length=2000)
    assert "482910" not in redact_sensitive_codes("Share OTP 482910 now")


def test_indian_upi_rules_cover_all_key_patterns():
    res = analyze_indian_upi_rules(
        "URGENT: Your KYC expired and electricity power will be disconnected tonight. "
        "Download AnyDesk, click http://bit.ly/pay-now, approve collect request and share your OTP."
    )
    cats = {r["category"] for r in res["matched_rules"]}
    assert "FAKE_KYC_UPDATE" in cats
    assert "ELECTRICITY_DISCONNECTION" in cats
    assert "REMOTE_ACCESS_APP" in cats
    assert "SUSPICIOUS_PAYMENT_LINK" in cats
    assert "UPI_COLLECT_REQUEST_SCAM" in cats
    assert "OTP_OR_UPI_PIN_REQUEST" in cats


def test_scam_detection_endpoints_and_module3_integration():
    # Register user via Module 1
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Priya Nair",
            "email": "priya.onnx@example.com",
            "phone": "9112233445",
            "password": "StrongPassword123!",
        },
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]

    # 1. Health endpoint
    health = client.get("/api/scam-detection/health")
    assert health.status_code == 200
    assert health.json()["model_name"] == "shravan37/kavach-scam-classifier"
    assert health.json()["framework"] == "onnxruntime"

    # 2. Empty message validation
    empty = client.post(
        "/api/scam-detection/analyze",
        headers=_auth(token),
        json={"message": "   ", "channel": "sms"},
    )
    assert empty.status_code == 400

    # If model isn't downloaded yet in offline CI, skip live inference assertions
    if not model_loader.loaded and not model_loader.load():
        pytest.skip(f"ONNX model unavailable in this environment: {model_loader.load_error}")

    # 3. Live ONNX inference on a real Indian scam message
    scam_res = client.post(
        "/api/scam-detection/analyze",
        headers=_auth(token),
        json={
            "message": "Dear customer Your Electricity power will be disconnected tonight at 9:30 pm from electricity office. Share OTP 583920 immediately.",
            "channel": "sms",
        },
    )
    assert scam_res.status_code == 200, scam_res.text
    sd = scam_res.json()
    assert sd["classification"] == "SCAM"
    assert sd["scam_probability_percent"] >= 45.0
    assert sd["confidence_percent"] >= sd["scam_probability_percent"]
    assert "583920" not in sd["redacted_preview"]
    assert sd["auto_block_payment"] is False
    assert "recent_scam_message_warning" in sd["threat_indicators_emitted"]

    # 4. Live ONNX inference on a legitimate message
    legit_res = client.post(
        "/api/scam-detection/analyze",
        headers=_auth(token),
        json={
            "message": "Hey, thanks for covering lunch yesterday! I am sending you Rs 300 on UPI now.",
            "channel": "whatsapp",
        },
    )
    assert legit_res.status_code == 200
    ld = legit_res.json()
    assert ld["classification"] in ("LEGITIMATE", "UNCERTAIN")

    # 5. History endpoint (no raw message text)
    hist = client.get("/api/scam-detection/history", headers=_auth(token))
    assert hist.status_code == 200
    assert len(hist.json()) == 2
    assert "583920" not in hist.text
    assert "Electricity power" not in hist.text

    # 6. Module 3 elevates risk score using emitted threat indicators without auto-blocking
    txn = client.post(
        "/api/v1/tx-security/initiate",
        headers=_auth(token),
        json={"recipient_upi_id": "unknown.person@kavachupi", "amount": 2500.00},
    )
    assert txn.status_code == 201
    assert txn.json()["risk_score"] >= 30.0
    assert txn.json()["state"] != "REJECTED"
    assert any(e["code"] == "MODULE4_THREAT_SIGNAL" for e in txn.json()["risk_explanations"])
