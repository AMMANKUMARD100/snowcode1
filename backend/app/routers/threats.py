"""FastAPI router for KavachUPI Module 4: Scam & Device Threat Detection."""

import json
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_client_ip, get_current_user, log_security_event
from app.models import DeviceThreatSignal, ScamScanLog, User
from app.routers.alerts_recovery import create_security_alert
from app.scam_engine.detector import ScamMessageDetector
from app.scam_engine.training_scenarios import TRAINING_SCENARIOS
from app.schemas import (
    DeviceThreatSignalResponse,
    DeviceThreatSignalUpdateRequest,
    ScamScanRequest,
    ScamScanResponse,
    TrainingScenarioResponse,
    TrainingSubmissionRequest,
    TrainingSubmissionResponse,
)

router = APIRouter(prefix="/api/v1/threats", tags=["Module 4: Scam & Device Threat Detection"])

detector = ScamMessageDetector()


def compute_threat_boost_and_warnings(signal: DeviceThreatSignal | None) -> tuple[float, List[str]]:
    """Convert boolean threat indicators into a risk boost (0-45) and user warnings."""
    if not signal:
        return 0.0, []

    boost = 0.0
    warnings: List[str] = []

    if signal.on_active_call:
        boost += 18.0
        warnings.append("Active phone call warning: Disconnect and independently verify unexpected payment instructions.")
    if signal.screen_sharing_active:
        boost += 24.0
        warnings.append("Screen-sharing warning: Stop screen sharing immediately before entering any payment credentials.")
    if signal.unexpected_otp_alert:
        boost += 16.0
        warnings.append("Unexpected OTP alert: Never share an OTP. Only use OTPs for actions you initiated.")
    if signal.recent_scam_message_warning:
        boost += 18.0
        warnings.append("Recent scam message detected: Pause and verify the recipient before sending money.")
    if signal.sideloaded_app_risk:
        boost += 12.0
        warnings.append("Untrusted/sideloaded app risk flagged on device.")
    if signal.accessibility_abuse_risk:
        boost += 16.0
        warnings.append("High-risk accessibility permission detected on device.")
    if signal.sms_permission_risk:
        boost += 10.0
        warnings.append("Sensitive SMS-reading permission risk flagged on device.")
    if signal.remote_control_risk:
        boost += 22.0
        warnings.append("Remote-control app risk detected on device (e.g. AnyDesk/TeamViewer).")

    return min(45.0, boost), warnings


def _signal_to_response(signal: DeviceThreatSignal) -> DeviceThreatSignalResponse:
    boost, warnings = compute_threat_boost_and_warnings(signal)
    return DeviceThreatSignalResponse(
        on_active_call=signal.on_active_call,
        screen_sharing_active=signal.screen_sharing_active,
        unexpected_otp_alert=signal.unexpected_otp_alert,
        recent_scam_message_warning=signal.recent_scam_message_warning,
        sideloaded_app_risk=signal.sideloaded_app_risk,
        accessibility_abuse_risk=signal.accessibility_abuse_risk,
        sms_permission_risk=signal.sms_permission_risk,
        remote_control_risk=signal.remote_control_risk,
        source=signal.source,
        active_risk_boost=boost,
        warnings=warnings,
        updated_at=signal.updated_at,
    )


def _get_or_create_signal(db: Session, user_id: str) -> DeviceThreatSignal:
    signal = db.query(DeviceThreatSignal).filter(DeviceThreatSignal.user_id == user_id).first()
    if not signal:
        signal = DeviceThreatSignal(user_id=user_id)
        db.add(signal)
        db.commit()
        db.refresh(signal)
    return signal


@router.post("/scan-message", response_model=ScamScanResponse)
def scan_scam_message(
    payload: ScamScanRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Analyse a user-submitted SMS or chat message for scam indicators (no raw message persisted)."""
    result = detector.analyze(payload.message)

    # Save privacy-minimal summary log only
    log_row = ScamScanLog(
        user_id=user.id,
        scam_probability=result["scam_probability"],
        risk_classification=result["risk_classification"],
        detected_categories_json=json.dumps([c["category"] for c in result["detected_categories"]]),
        recommended_action=result["recommended_action"][:255],
    )
    db.add(log_row)

    # If High or Critical scam detected, update threat signal flag for Modules 2 & 3
    if result["risk_classification"] in ("High", "Critical"):
        signal = _get_or_create_signal(db, user.id)
        signal.recent_scam_message_warning = True
        create_security_alert(
            db=db,
            user_id=user.id,
            alert_type="SCAM_MESSAGE_DETECTED",
            severity="critical" if result["risk_classification"] == "Critical" else "high",
            title=f"Scam Message Detected ({result['risk_classification']})",
            message=f"Detector found {result['scam_probability']}% scam probability. {result['recommended_action']}",
        )
        log_security_event(
            db=db,
            user_id=user.id,
            event_type="SCAM_MESSAGE_DETECTED",
            description=(
                f"Scam detector flagged {result['risk_classification']} risk "
                f"({result['scam_probability']}% probability)."
            ),
            ip_address=get_client_ip(request),
            status_label="warning",
        )

    db.commit()
    return ScamScanResponse(**result)


@router.get("/signals", response_model=DeviceThreatSignalResponse)
def get_active_threat_signals(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve active user-consented threat indicator flags used by Modules 2 & 3."""
    signal = _get_or_create_signal(db, user.id)
    return _signal_to_response(signal)


@router.put("/signals", response_model=DeviceThreatSignalResponse)
def update_active_threat_signals(
    payload: DeviceThreatSignalUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update manual safety toggles (web) or consented Android device threat flags (booleans only)."""
    signal = _get_or_create_signal(db, user.id)

    for field_name in (
        "on_active_call",
        "screen_sharing_active",
        "unexpected_otp_alert",
        "recent_scam_message_warning",
        "sideloaded_app_risk",
        "accessibility_abuse_risk",
        "sms_permission_risk",
        "remote_control_risk",
    ):
        val = getattr(payload, field_name)
        if val is not None:
            setattr(signal, field_name, val)

    signal.source = payload.source
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="THREAT_SIGNALS_UPDATED",
        description=f"Updated device/scam threat flags (source={payload.source}).",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(signal)
    return _signal_to_response(signal)


@router.get("/training/scenarios", response_model=List[TrainingScenarioResponse])
def list_training_scenarios(user: User = Depends(get_current_user)):
    """Return simulated messages for scam awareness training (without revealing answers)."""
    return [
        TrainingScenarioResponse(
            id=s["id"],
            sender=s["sender"],
            channel=s["channel"],
            message=s["message"],
        )
        for s in TRAINING_SCENARIOS
    ]


@router.post("/training/submit", response_model=TrainingSubmissionResponse)
def submit_training_answer(
    payload: TrainingSubmissionRequest,
    user: User = Depends(get_current_user),
):
    """Evaluate a user's answer in scam awareness practice mode."""
    scenario = next((s for s in TRAINING_SCENARIOS if s["id"] == payload.scenario_id), None)
    if not scenario:
        raise HTTPException(status_code=404, detail="Training scenario not found.")

    correct = payload.user_marked_suspicious == scenario["is_suspicious"]
    score = 100 if correct else 0

    return TrainingSubmissionResponse(
        scenario_id=scenario["id"],
        correct=correct,
        actual_is_suspicious=scenario["is_suspicious"],
        score=score,
        expected_indicators=scenario["indicators"],
        explanation=scenario["explanation"],
    )
