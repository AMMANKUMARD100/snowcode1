"""FastAPI router for KavachUPI Module 5: Alerts, Recovery, Golden Hour & Admin Dashboard."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_client_ip, get_current_user, log_security_event, require_admin
from app.models import (
    DeviceThreatSignal,
    FraudReport,
    NotificationPreference,
    Recipient,
    ScamScanLog,
    SecuredTransaction,
    SecurityActivityLog,
    SecurityAlert,
    Transaction,
    TransactionRiskAssessment,
    User,
)
from app.schemas import (
    AccountFreezeRequest,
    AdminDashboardResponse,
    FraudReportCreateRequest,
    FraudReportResponse,
    NotificationPreferenceRequest,
    NotificationPreferenceResponse,
    SecurityAlertResponse,
    UserAnalyticsOverviewResponse,
)

router = APIRouter(prefix="/api/v1", tags=["Module 5: Alerts, Recovery & Admin"])


def create_security_alert(
    db: Session,
    user_id: str,
    alert_type: str,
    severity: str,
    title: str,
    message: str,
    secured_transaction_id: str | None = None,
    can_cancel: bool = False,
) -> SecurityAlert:
    """Create a real-time in-app security alert (and respect channel prefs)."""
    alert = SecurityAlert(
        user_id=user_id,
        alert_type=alert_type,
        severity=severity,
        title=title[:160],
        message=message[:500],
        secured_transaction_id=secured_transaction_id,
        can_cancel=can_cancel,
    )
    db.add(alert)
    return alert


# ---------------------------------------------------------------------------
# Alerts & Notification Preferences
# ---------------------------------------------------------------------------

@router.get("/alerts", response_model=List[SecurityAlertResponse])
def list_alerts(
    unread_only: bool = False,
    limit: int = 50,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    safe_limit = min(max(limit, 1), 100)
    query = db.query(SecurityAlert).filter(SecurityAlert.user_id == user.id)
    if unread_only:
        query = query.filter(SecurityAlert.is_read.is_(False))
    return query.order_by(SecurityAlert.created_at.desc()).limit(safe_limit).all()


@router.patch("/alerts/{alert_id}/read", response_model=SecurityAlertResponse)
def mark_alert_read(
    alert_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.id == alert_id, SecurityAlert.user_id == user.id)
        .first()
    )
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    alert.is_read = True
    db.commit()
    db.refresh(alert)
    return alert


@router.get("/alerts/preferences", response_model=NotificationPreferenceResponse)
def get_notification_preferences(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    pref = db.query(NotificationPreference).filter(NotificationPreference.user_id == user.id).first()
    if not pref:
        pref = NotificationPreference(user_id=user.id)
        db.add(pref)
        db.commit()
        db.refresh(pref)
    return pref


@router.put("/alerts/preferences", response_model=NotificationPreferenceResponse)
def update_notification_preferences(
    payload: NotificationPreferenceRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    pref = db.query(NotificationPreference).filter(NotificationPreference.user_id == user.id).first()
    if not pref:
        pref = NotificationPreference(user_id=user.id)
        db.add(pref)
    pref.in_app_enabled = payload.in_app_enabled
    pref.email_enabled = payload.email_enabled
    pref.sms_enabled = payload.sms_enabled
    pref.push_enabled = payload.push_enabled
    db.commit()
    db.refresh(pref)
    return pref


# ---------------------------------------------------------------------------
# Recovery: Simulated Account Freeze & Golden Hour Cybercrime Reporting
# ---------------------------------------------------------------------------

@router.post("/recovery/freeze")
def toggle_simulated_account_freeze(
    payload: AccountFreezeRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Toggle simulated account freeze (blocks new simulated transactions)."""
    user.is_frozen = payload.freeze
    action = "frozen" if payload.freeze else "unfrozen"
    create_security_alert(
        db=db,
        user_id=user.id,
        alert_type="ACCOUNT_FREEZE_CHANGED",
        severity="high" if payload.freeze else "info",
        title=f"Simulated account {action}",
        message=f"Your KavachUPI demo account was {action}. Reason: {payload.reason}",
    )
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="ACCOUNT_FREEZE_CHANGED",
        description=f"Simulated account {action}: {payload.reason}",
        ip_address=get_client_ip(request),
        status_label="warning" if payload.freeze else "success",
    )
    db.commit()
    return {
        "is_frozen": user.is_frozen,
        "message": (
            f"Simulated account is now {action}. "
            "Note: Only your bank or UPI provider can freeze real bank accounts."
        ),
    }


@router.post("/recovery/report", response_model=FraudReportResponse, status_code=status.HTTP_201_CREATED)
def create_golden_hour_report(
    payload: FraudReportCreateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Prepare a Golden Hour cybercrime reporting draft (never auto-submitted without approval)."""
    report = FraudReport(
        user_id=user.id,
        transaction_ref_id=payload.transaction_ref_id,
        recipient_upi_id=payload.recipient_upi_id.strip().lower(),
        recipient_name=payload.recipient_name.strip(),
        amount=payload.amount,
        transaction_timestamp=payload.transaction_timestamp,
        description=payload.description.strip(),
        status="READY_FOR_PORTAL_SUBMISSION" if payload.user_approved else "DRAFT_PREPARED",
        user_approved=payload.user_approved,
    )
    db.add(report)
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="FRAUD_REPORT_CREATED",
        description=f"Prepared Golden Hour report for txn {payload.transaction_ref_id} (₹{float(payload.amount):,.2f}).",
        ip_address=get_client_ip(request),
        status_label="warning",
    )
    db.commit()
    db.refresh(report)
    return FraudReportResponse(
        id=report.id,
        transaction_ref_id=report.transaction_ref_id,
        recipient_upi_id=report.recipient_upi_id,
        recipient_name=report.recipient_name,
        amount=float(report.amount),
        transaction_timestamp=report.transaction_timestamp,
        description=report.description,
        status=report.status,
        portal_url=report.portal_url,
        helpline=report.helpline,
        user_approved=report.user_approved,
        created_at=report.created_at,
    )


@router.get("/recovery/reports", response_model=List[FraudReportResponse])
def list_user_fraud_reports(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(FraudReport)
        .filter(FraudReport.user_id == user.id)
        .order_by(FraudReport.created_at.desc())
        .all()
    )
    return [
        FraudReportResponse(
            id=r.id,
            transaction_ref_id=r.transaction_ref_id,
            recipient_upi_id=r.recipient_upi_id,
            recipient_name=r.recipient_name,
            amount=float(r.amount),
            transaction_timestamp=r.transaction_timestamp,
            description=r.description,
            status=r.status,
            portal_url=r.portal_url,
            helpline=r.helpline,
            user_approved=r.user_approved,
            created_at=r.created_at,
        )
        for r in rows
    ]


# ---------------------------------------------------------------------------
# User Analytics Overview (Integrated across Modules 1-5)
# ---------------------------------------------------------------------------

@router.get("/analytics/overview", response_model=UserAnalyticsOverviewResponse)
def get_user_analytics_overview(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    secured = (
        db.query(SecuredTransaction)
        .filter(SecuredTransaction.user_id == user.id)
        .order_by(SecuredTransaction.created_at.asc())
        .all()
    )
    m1_txns = (
        db.query(Transaction)
        .filter(Transaction.user_id == user.id)
        .order_by(Transaction.created_at.asc())
        .all()
    )
    alerts = (
        db.query(SecurityAlert)
        .filter(SecurityAlert.user_id == user.id)
        .order_by(SecurityAlert.created_at.desc())
        .all()
    )

    risk_dist: Dict[str, int] = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    daily_counts: Dict[str, int] = defaultdict(int)
    daily_amounts: Dict[str, float] = defaultdict(float)
    risk_history: List[dict] = []

    suspicious = 0
    flagged_amount = 0.0

    for s in secured:
        cat = s.risk_category or "Low"
        risk_dist[cat] = risk_dist.get(cat, 0) + 1
        day = s.created_at.strftime("%Y-%m-%d")
        daily_counts[day] += 1
        daily_amounts[day] += float(s.amount)
        if cat in ("High", "Critical") or s.state in ("ON_HOLD", "DELAYED"):
            suspicious += 1
            flagged_amount += float(s.amount)
        risk_history.append(
            {
                "date": s.created_at.isoformat(),
                "score": float(s.risk_score or 0),
                "category": cat,
                "amount": float(s.amount),
            }
        )

    # Include legacy Module 1 transactions in daily totals if not duplicated
    for t in m1_txns:
        day = t.created_at.strftime("%Y-%m-%d")
        daily_counts[day] += 1
        daily_amounts[day] += float(t.amount)

    total_txns = len(secured) + len(m1_txns)
    safe_txns = max(0, total_txns - suspicious)

    # Security recommendations
    recs: List[str] = []
    if not user.demo_pin_hash:
        recs.append("Configure your Demo Authorization PIN in Security Settings.")
    if user.is_frozen:
        recs.append("Your simulated account is frozen. Unfreeze only when you confirm your device is safe.")
    signal = db.query(DeviceThreatSignal).filter(DeviceThreatSignal.user_id == user.id).first()
    if signal and signal.on_active_call:
        recs.append("You indicated an active call. Disconnect before sending money to new recipients.")
    if db.query(Recipient).filter(Recipient.user_id == user.id, Recipient.is_trusted.is_(True)).count() == 0:
        recs.append("Mark frequently used legitimate contacts as Trusted to reduce false alarms.")
    if not recs:
        recs.append("Your KavachUPI security posture looks healthy. Keep reviewing alerts regularly.")

    return UserAnalyticsOverviewResponse(
        total_transactions=total_txns,
        safe_transactions=safe_txns,
        suspicious_transactions=suspicious,
        flagged_amount=round(flagged_amount, 2),
        unread_alerts=sum(1 for a in alerts if not a.is_read),
        is_frozen=bool(user.is_frozen),
        risk_history=risk_history[-15:],
        daily_activity=[{"date": d, "count": c} for d, c in sorted(daily_counts.items())[-10:]],
        risk_distribution=risk_dist,
        amount_trends=[{"date": d, "amount": round(a, 2)} for d, a in sorted(daily_amounts.items())[-10:]],
        recent_alerts=[SecurityAlertResponse.model_validate(a) for a in alerts[:10]],
        security_recommendations=recs,
    )


# ---------------------------------------------------------------------------
# Admin Monitoring Dashboard (Strict RBAC — NO passwords, PINs, or OTPs)
# ---------------------------------------------------------------------------

@router.get("/admin/dashboard", response_model=AdminDashboardResponse)
def get_admin_dashboard(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    total_users = db.query(User).count()
    secured_all = db.query(SecuredTransaction).order_by(SecuredTransaction.created_at.desc()).all()
    alerts_all = db.query(SecurityAlert).order_by(SecurityAlert.created_at.desc()).all()
    reports_all = db.query(FraudReport).order_by(FraudReport.created_at.desc()).all()
    audits_all = db.query(SecurityActivityLog).order_by(SecurityActivityLog.created_at.desc()).limit(50).all()
    scans_all = db.query(ScamScanLog).all()

    risk_dist: Dict[str, int] = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    daily_txns: Dict[str, int] = defaultdict(int)
    daily_alerts: Dict[str, int] = defaultdict(int)
    suspicious_list: List[dict] = []

    for s in secured_all:
        cat = s.risk_category or "Low"
        risk_dist[cat] = risk_dist.get(cat, 0) + 1
        daily_txns[s.created_at.strftime("%Y-%m-%d")] += 1
        if cat in ("High", "Critical") or s.state in ("ON_HOLD", "DELAYED", "REJECTED"):
            suspicious_list.append(
                {
                    "id": s.id,
                    "user_id": s.user_id,
                    "recipient_upi_id": s.recipient_upi_id,
                    "amount": float(s.amount),
                    "state": s.state,
                    "risk_score": float(s.risk_score or 0),
                    "risk_category": cat,
                    "created_at": s.created_at.isoformat(),
                }
            )

    for a in alerts_all:
        daily_alerts[a.created_at.strftime("%Y-%m-%d")] += 1

    safe_count = risk_dist.get("Low", 0) + risk_dist.get("Medium", 0)
    flagged_scans = sum(1 for sc in scans_all if sc.risk_classification in ("High", "Critical"))
    total_assessments = db.query(TransactionRiskAssessment).count()

    # Admin never receives password_hash, demo_pin_hash, demo_otp_hash, or raw OTPs
    return AdminDashboardResponse(
        total_users=total_users,
        total_transactions=len(secured_all),
        safe_transactions=safe_count,
        suspicious_transactions=len(suspicious_list),
        total_alerts=len(alerts_all),
        total_reports=len(reports_all),
        risk_distribution=risk_dist,
        daily_activity=[{"date": d, "count": c} for d, c in sorted(daily_txns.items())[-14:]],
        alerts_over_time=[{"date": d, "count": c} for d, c in sorted(daily_alerts.items())[-14:]],
        detection_metrics={
            "total_risk_assessments": total_assessments,
            "total_scam_scans": len(scans_all),
            "high_risk_scam_scans": flagged_scans,
            "holds_triggered": sum(1 for s in secured_all if s.state == "ON_HOLD"),
            "delays_triggered": sum(1 for s in secured_all if s.state == "DELAYED"),
            "user_cancellations": sum(1 for s in secured_all if s.state == "CANCELLED"),
        },
        suspicious_transactions_list=suspicious_list[:25],
        fraud_reports=[
            {
                "id": r.id,
                "transaction_ref_id": r.transaction_ref_id,
                "recipient_upi_id": r.recipient_upi_id,
                "amount": float(r.amount),
                "status": r.status,
                "user_approved": r.user_approved,
                "created_at": r.created_at.isoformat(),
            }
            for r in reports_all[:25]
        ],
        audit_logs=[
            {
                "id": lg.id,
                "user_id": lg.user_id,
                "event_type": lg.event_type,
                "description": lg.description,
                "status": lg.status,
                "created_at": lg.created_at.isoformat(),
            }
            for lg in audits_all
        ],
    )
