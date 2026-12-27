"""Service orchestrating pretrained ONNX scam detection, rules, and Module 2/3 integration."""

import json
import logging
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.config import get_settings
from app.deps import log_security_event
from app.models import DeviceThreatSignal, ScamScanLog
from app.routers.alerts_recovery import create_security_alert
from app.scam_detection.classifier import KavachOnnxClassifier
from app.scam_detection.model_loader import model_loader
from app.scam_detection.preprocessing import normalize_message, prepare_for_model
from app.scam_detection.scam_rules import analyze_indian_upi_rules
from app.scam_detection.schemas import (
    RuleMatchDetail,
    ScamAnalyzeResponse,
    ScamHistoryItemResponse,
)

logger = logging.getLogger("kavachupi.scam_detection")

_classifier = KavachOnnxClassifier(model_loader)


def _derive_risk_level(
    classification: str,
    scam_prob_pct: float,
    has_critical_rule: bool,
    rule_count: int,
) -> str:
    if classification == "SCAM":
        if scam_prob_pct >= 80.0 or has_critical_rule:
            return "Critical"
        return "High"
    if classification == "UNCERTAIN":
        return "Medium"
    # Model predicted LEGITIMATE; contextual rules may raise caution to Medium without overriding model label
    if has_critical_rule or rule_count >= 2:
        return "Medium"
    return "Low"


def _build_explanation_and_action(
    classification: str,
    scam_prob_pct: float,
    confidence_pct: float,
    matched_rules: List[Dict[str, Any]],
    threshold: float,
) -> tuple[str, str]:
    parts: List[str] = [
        f"Pretrained Kavach Scam Classifier predicted {classification} "
        f"(scam probability: {scam_prob_pct:.1f}%, model confidence: {confidence_pct:.1f}%, "
        f"decision threshold: {threshold:.2f})."
    ]

    if matched_rules:
        labels = ", ".join(r["label"] for r in matched_rules)
        parts.append(f"Contextual Indian UPI rule warnings detected: {labels}.")
        for r in matched_rules[:3]:
            parts.append(r["explanation"])
    elif classification == "SCAM":
        parts.append(
            "Even without an exact keyword rule match, the message phrasing closely resembles scam patterns learned by the pretrained model."
        )
    elif classification == "UNCERTAIN":
        parts.append(
            "The score falls near the model's decision boundary. Treat with caution and verify independently."
        )
    else:
        parts.append("No strong scam phrase rules matched.")

    if classification == "SCAM":
        if scam_prob_pct >= 80.0:
            action = (
                "High-likelihood scam. Do NOT transfer money, share OTP/UPI PIN, click links, "
                "or install remote-access apps. Disconnect any active call and report suspected fraud to 1930."
            )
        else:
            action = (
                "Likely scam message. Pause before paying and independently verify the sender using "
                "an official bank or utility website/helpline."
            )
    elif classification == "UNCERTAIN":
        action = (
            "Borderline result. Verify the sender through an independent official channel before taking any payment action."
        )
    else:
        if matched_rules:
            action = (
                "Model classified this as LEGITIMATE, but contextual warnings were found. "
                "Double-check any links or requests for PIN/OTP before proceeding."
            )
        else:
            action = (
                "Message appears legitimate based on the model, though you should always verify unexpected payment requests."
            )

    return " ".join(parts), action


def _emit_threat_indicators(
    db: Session,
    user_id: str,
    classification: str,
    matched_rules: List[Dict[str, Any]],
    ip_address: Optional[str],
    scam_prob_pct: float,
    recommended_action: str,
) -> List[str]:
    """Send extracted threat indicators to Module 2/3 without auto-blocking any payment."""
    emitted: List[str] = []
    if classification != "SCAM" and not any(r["severity"] == "critical" for r in matched_rules):
        return emitted

    signal = db.query(DeviceThreatSignal).filter(DeviceThreatSignal.user_id == user_id).first()
    if not signal:
        signal = DeviceThreatSignal(user_id=user_id)
        db.add(signal)

    if classification == "SCAM":
        signal.recent_scam_message_warning = True
        emitted.append("recent_scam_message_warning")

    categories = {r["category"] for r in matched_rules}
    if "REMOTE_ACCESS_APP" in categories:
        signal.remote_control_risk = True
        emitted.append("remote_control_risk")
    if "OTP_OR_UPI_PIN_REQUEST" in categories:
        signal.unexpected_otp_alert = True
        emitted.append("unexpected_otp_alert")

    if classification == "SCAM":
        create_security_alert(
            db=db,
            user_id=user_id,
            alert_type="SCAM_MESSAGE_DETECTED",
            severity="critical" if scam_prob_pct >= 80.0 else "high",
            title=f"Scam Message Detected ({scam_prob_pct:.1f}%)",
            message=recommended_action[:480],
        )
        log_security_event(
            db=db,
            user_id=user_id,
            event_type="KAVACH_SCAM_CLASSIFIER_FLAG",
            description=(
                f"Pretrained Kavach Scam Classifier flagged SCAM "
                f"(probability={scam_prob_pct:.1f}%, indicators={','.join(emitted)})."
            ),
            ip_address=ip_address,
            status_label="warning",
        )

    return emitted


def analyze_message_service(
    message: str,
    db: Session,
    user_id: Optional[str] = None,
    ip_address: Optional[str] = None,
) -> ScamAnalyzeResponse:
    """Validate input, run ONNX model + Indian UPI rules, and persist privacy-minimal log."""
    settings = get_settings()
    cleaned = normalize_message(message, max_length=settings.SCAM_MAX_MESSAGE_LENGTH)
    model_input, redacted_preview = prepare_for_model(cleaned)

    # Ensure model is loaded (loaded once at startup in production)
    if not model_loader.loaded:
        model_loader.load()

    # 1. Primary prediction from pretrained Hugging Face ONNX model
    model_result = _classifier.predict(model_input)

    # 2. Contextual Indian UPI scam rules (never blindly overrides model label)
    rule_result = analyze_indian_upi_rules(cleaned)

    risk_level = _derive_risk_level(
        classification=model_result["classification"],
        scam_prob_pct=model_result["scam_probability_percent"],
        has_critical_rule=rule_result["has_critical_rule"],
        rule_count=rule_result["rule_flag_count"],
    )

    explanation, recommended_action = _build_explanation_and_action(
        classification=model_result["classification"],
        scam_prob_pct=model_result["scam_probability_percent"],
        confidence_pct=model_result["confidence_percent"],
        matched_rules=rule_result["matched_rules"],
        threshold=model_result["decision_threshold"],
    )

    # 3. Log privacy-minimal metadata only (NEVER raw message text) and emit threat indicators
    emitted: List[str] = []
    if user_id:
        categories = [r["category"] for r in rule_result["matched_rules"]]
        scan_log = ScamScanLog(
            user_id=user_id,
            scam_probability=model_result["scam_probability_percent"],
            risk_classification=risk_level,
            detected_categories_json=json.dumps(categories),
            recommended_action=recommended_action[:255],
        )
        db.add(scan_log)
        emitted = _emit_threat_indicators(
            db=db,
            user_id=user_id,
            classification=model_result["classification"],
            matched_rules=rule_result["matched_rules"],
            ip_address=ip_address,
            scam_prob_pct=model_result["scam_probability_percent"],
            recommended_action=recommended_action,
        )
        db.commit()

    # Never log sensitive message body
    logger.info(
        "Scam scan completed: label=%s p_scam=%.2f%% conf=%.2f%% latency=%.1fms rules=%d",
        model_result["classification"],
        model_result["scam_probability_percent"],
        model_result["confidence_percent"],
        model_result["inference_latency_ms"],
        rule_result["rule_flag_count"],
    )

    return ScamAnalyzeResponse(
        classification=model_result["classification"],
        raw_model_label=model_result["raw_model_label"],
        scam_probability=model_result["scam_probability"],
        scam_probability_percent=model_result["scam_probability_percent"],
        legitimate_probability=model_result["legitimate_probability"],
        confidence_score=model_result["confidence_score"],
        confidence_percent=model_result["confidence_percent"],
        probability_calibration_note=model_result["probability_calibration_note"],
        decision_threshold=model_result["decision_threshold"],
        risk_level=risk_level,
        suspicious_phrases=rule_result["suspicious_phrases"],
        contextual_rule_matches=[
            RuleMatchDetail(**r) for r in rule_result["matched_rules"]
        ],
        explanation=explanation,
        recommended_action=recommended_action,
        redacted_preview=redacted_preview,
        threat_indicators_emitted=emitted,
        auto_block_payment=False,
        model_name=model_result["model_name"],
        framework=model_result["framework"],
        token_count=model_result["token_count"],
        inference_latency_ms=model_result["inference_latency_ms"],
    )


def get_scan_history(
    db: Session,
    user_id: str,
    limit: int = 30,
) -> List[ScamHistoryItemResponse]:
    safe_limit = min(max(limit, 1), 100)
    rows = (
        db.query(ScamScanLog)
        .filter(ScamScanLog.user_id == user_id)
        .order_by(ScamScanLog.created_at.desc())
        .limit(safe_limit)
        .all()
    )
    return [
        ScamHistoryItemResponse(
            id=r.id,
            scam_probability=float(r.scam_probability),
            risk_classification=r.risk_classification,
            detected_categories=json.loads(r.detected_categories_json or "[]"),
            recommended_action=r.recommended_action,
            created_at=r.created_at,
        )
        for r in rows
    ]
