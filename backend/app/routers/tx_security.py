"""FastAPI router for KavachUPI Module 3: Intelligent Transaction Security."""

from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import secrets
from typing import Any, Dict, List, Optional, Set

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_client_ip, get_current_user, log_security_event
from app.ml.engine import BehaviourAnalysisEngine
from app.models import (
    DeviceThreatSignal,
    LimitChangeRequest,
    MockUpiAccount,
    Recipient,
    SecuredTransaction,
    Transaction,
    TransactionLimitConfig,
    TransactionStateAudit,
    User,
    VerifiedBiller,
)
from app.routers.alerts_recovery import create_security_alert
from app.routers.threats import compute_threat_boost_and_warnings
from app.schemas import (
    LimitIncreaseRequestCreate,
    LimitIncreaseRequestResponse,
    SecuredTransactionInitiateRequest,
    SecuredTransactionResponse,
    SecuredTransactionVerifyRequest,
    TransactionStateAuditResponse,
    VerifiedBillerResponse,
)
from app.security import hash_secret, verify_secret
from app.security_engine.config import DEFAULT_SECURITY_POLICY
from app.security_engine.state_machine import (
    InvalidStateTransitionError,
    TransactionState,
    transition_state,
)
from app.security_engine.velocity import detect_velocity_anomalies

router = APIRouter(prefix="/api/v1/tx-security", tags=["Module 3: Intelligent Transaction Security"])

ml_engine = BehaviourAnalysisEngine()
policy = DEFAULT_SECURITY_POLICY


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_daytime(hour: int, start_hour: int, end_hour: int) -> bool:
    if start_hour <= end_hour:
        return start_hour <= hour < end_hour
    return hour >= start_hour or hour < end_hour


def _seed_default_verified_billers(db: Session) -> None:
    """Seed a small system-curated allowlist of verified billers for demo purposes."""
    if db.query(VerifiedBiller).count() > 0:
        return
    defaults = [
        VerifiedBiller(
            biller_name="State Electricity Board",
            upi_id="bescom.bills@kavachupi",
            category="electricity",
            max_auto_exempt_amount=Decimal("30000.00"),
        ),
        VerifiedBiller(
            biller_name="City Water Supply",
            upi_id="waterboard@kavachupi",
            category="water",
            max_auto_exempt_amount=Decimal("15000.00"),
        ),
        VerifiedBiller(
            biller_name="National Telecom Postpaid",
            upi_id="telecom.postpaid@kavachupi",
            category="telecom",
            max_auto_exempt_amount=Decimal("10000.00"),
        ),
    ]
    db.add_all(defaults)
    db.commit()


def _to_response(
    db: Session,
    txn: SecuredTransaction,
    demo_otp_preview: Optional[str] = None,
) -> SecuredTransactionResponse:
    audits = (
        db.query(TransactionStateAudit)
        .filter(TransactionStateAudit.secured_transaction_id == txn.id)
        .order_by(TransactionStateAudit.created_at.asc())
        .all()
    )
    return SecuredTransactionResponse(
        id=txn.id,
        sender_upi_id=txn.sender_upi_id,
        recipient_upi_id=txn.recipient_upi_id,
        recipient_name=txn.recipient_name,
        amount=float(txn.amount),
        note=txn.note,
        state=txn.state,
        risk_score=float(txn.risk_score) if txn.risk_score is not None else None,
        risk_category=txn.risk_category,
        risk_explanations=json.loads(txn.risk_explanations_json or "[]"),
        velocity_flags=json.loads(txn.velocity_flags_json or "[]"),
        is_verified_biller=txn.is_verified_biller,
        requires_extra_confirmation=txn.requires_extra_confirmation,
        requires_otp=txn.requires_otp,
        otp_verified=txn.otp_verified,
        demo_pin_verified=txn.demo_pin_verified,
        user_confirmed=txn.user_confirmed,
        delay_until=txn.delay_until,
        delay_reason=txn.delay_reason,
        hold_reason=txn.hold_reason,
        limit_override_requested=txn.limit_override_requested,
        limit_override_approved=txn.limit_override_approved,
        demo_otp_preview=demo_otp_preview,
        created_at=txn.created_at,
        updated_at=txn.updated_at,
        audit_trail=[TransactionStateAuditResponse.model_validate(a) for a in audits],
    )


def _load_history_for_risk(db: Session, user_id: str) -> List[Dict[str, Any]]:
    rows = (
        db.query(Transaction)
        .filter(Transaction.user_id == user_id)
        .order_by(Transaction.created_at.asc())
        .all()
    )
    return [
        {
            "id": r.id,
            "recipient_upi_id": r.recipient_upi_id,
            "recipient_name": r.recipient_name,
            "amount": float(r.amount),
            "created_at": r.created_at,
        }
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Verified Biller Allowlist (read-only for users)
# ---------------------------------------------------------------------------

@router.get("/billers", response_model=List[VerifiedBillerResponse])
def list_verified_billers(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List system-verified billers eligible for the immediate-payment exception."""
    _seed_default_verified_billers(db)
    return db.query(VerifiedBiller).filter(VerifiedBiller.is_active.is_(True)).all()


# ---------------------------------------------------------------------------
# Initiate Secured Transaction (consumes Module 2 + Velocity + Limits + Tiers)
# ---------------------------------------------------------------------------

@router.post("/initiate", response_model=SecuredTransactionResponse, status_code=status.HTTP_201_CREATED)
def initiate_secured_transaction(
    payload: SecuredTransactionInitiateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Initiate a transaction, consume Module 2 risk analysis, apply velocity/limits/tier rules."""
    if getattr(user, "is_frozen", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your simulated account is currently frozen. Unfreeze it in Alerts & Recovery before initiating payments.",
        )

    _seed_default_verified_billers(db)

    sender_query = db.query(MockUpiAccount).filter(MockUpiAccount.user_id == user.id)
    sender_account = (
        sender_query.filter(MockUpiAccount.upi_id == payload.sender_upi_id.strip().lower()).first()
        if payload.sender_upi_id
        else sender_query.order_by(MockUpiAccount.is_primary.desc()).first()
    )
    if not sender_account:
        raise HTTPException(status_code=400, detail="No mock UPI account found.")

    cand_time = _ensure_utc(payload.timestamp) if payload.timestamp else datetime.now(timezone.utc)
    recipient_upi = payload.recipient_upi_id.strip().lower()

    recipient = (
        db.query(Recipient)
        .filter(Recipient.user_id == user.id, Recipient.upi_id == recipient_upi)
        .first()
    )
    recipient_name = (
        recipient.name
        if recipient
        else (payload.recipient_name.strip() if payload.recipient_name else recipient_upi.split("@")[0])
    )

    # Check system-curated verified biller allowlist (never user-supplied flag)
    biller = (
        db.query(VerifiedBiller)
        .filter(VerifiedBiller.upi_id == recipient_upi, VerifiedBiller.is_active.is_(True))
        .first()
    )
    is_verified_biller = bool(biller and payload.amount <= biller.max_auto_exempt_amount)

    # Create transaction in INITIATED state
    txn = SecuredTransaction(
        user_id=user.id,
        sender_upi_id=sender_account.upi_id,
        recipient_upi_id=recipient_upi,
        recipient_name=recipient_name,
        amount=payload.amount,
        note=payload.note.strip() if payload.note else None,
        state=TransactionState.INITIATED.value,
        is_verified_biller=is_verified_biller,
        limit_override_requested=payload.request_limit_override,
        created_at=cand_time,
    )
    db.add(txn)
    db.flush()

    db.add(
        TransactionStateAudit(
            secured_transaction_id=txn.id,
            from_state=None,
            to_state=TransactionState.INITIATED.value,
            actor="user",
            reason="Transaction initiated by user.",
        )
    )

    # Move to RISK_ANALYSIS_PENDING
    transition_state(
        db,
        txn,
        TransactionState.RISK_ANALYSIS_PENDING,
        reason="Sending transaction to Module 2 AI Behaviour Analysis Engine.",
        actor="system",
    )

    # Time-based & contact-based limits check
    limits = db.query(TransactionLimitConfig).filter(TransactionLimitConfig.user_id == user.id).first()
    exceeds_limit = False
    limit_message = ""
    if limits:
        if recipient is not None:
            contact_limit = recipient.custom_limit if recipient.custom_limit is not None else limits.known_contact_limit
            contact_label = f"saved contact ({recipient.name})" if recipient.custom_limit is not None else "known/saved contact"
            if payload.amount > contact_limit:
                exceeds_limit = True
                limit_message = f"Amount exceeds {contact_label} limit of ₹{contact_limit}."
        elif not is_verified_biller and payload.amount > limits.unknown_contact_limit:
            exceeds_limit = True
            limit_message = f"Amount exceeds unknown/unsaved recipient limit of ₹{limits.unknown_contact_limit}."

        if not exceeds_limit and payload.amount > limits.max_single_transaction:
            exceeds_limit = True
            limit_message = f"Amount exceeds single transaction limit of ₹{limits.max_single_transaction}."
        elif not exceeds_limit:
            is_day = _is_daytime(cand_time.hour, limits.daytime_start_hour, limits.daytime_end_hour)
            ceiling = limits.daytime_limit if is_day else limits.nighttime_limit
            window = "daytime" if is_day else "night-time"
            if payload.amount > ceiling:
                exceeds_limit = True
                limit_message = f"Amount exceeds {window} ceiling of ₹{ceiling}."

    if exceeds_limit and not payload.request_limit_override:
        transition_state(
            db,
            txn,
            TransactionState.REJECTED,
            reason=f"Rejected: {limit_message} (no override requested).",
            actor="policy",
        )
        log_security_event(
            db=db,
            user_id=user.id,
            event_type="TXN_REJECTED_LIMIT",
            description=limit_message,
            ip_address=get_client_ip(request),
            status_label="warning",
        )
        db.commit()
        db.refresh(txn)
        return _to_response(db, txn)

    # Load history & trusted contacts for Module 2 and velocity detection
    history = _load_history_for_risk(db, user.id)
    trusted_upis: Set[str] = {
        r[0].strip().lower()
        for r in db.query(Recipient.upi_id)
        .filter(Recipient.user_id == user.id, Recipient.is_trusted.is_(True))
        .all()
    }
    known_recipients: Set[str] = trusted_upis | {
        str(t["recipient_upi_id"]).strip().lower() for t in history
    }

    # Consume Module 2 risk analysis
    m2_result = ml_engine.analyze_transaction(
        candidate={
            "id": txn.id,
            "recipient_upi_id": recipient_upi,
            "recipient_name": recipient_name,
            "amount": float(payload.amount),
            "created_at": cand_time,
        },
        prior_history=history,
        trusted_upi_ids=trusted_upis,
        user_id=user.id,
    )

    # Also include recent SecuredTransaction records (pending/approved/etc.) for velocity detection
    recent_secured = (
        db.query(SecuredTransaction)
        .filter(SecuredTransaction.user_id == user.id, SecuredTransaction.id != txn.id)
        .all()
    )
    velocity_source = history + [
        {
            "recipient_upi_id": s.recipient_upi_id,
            "amount": float(s.amount),
            "created_at": s.created_at,
        }
        for s in recent_secured
    ]
    velocity_result = detect_velocity_anomalies(
        candidate_amount=float(payload.amount),
        candidate_recipient_upi=recipient_upi,
        candidate_time=cand_time,
        recent_transactions=velocity_source,
        known_recipients=known_recipients,
        policy=policy,
    )

    # Combine risk score with velocity bump and Module 4 active threat signals (capped at 100)
    combined_risk = float(m2_result["risk_score"])
    if velocity_result["is_suspicious"] and not is_verified_biller:
        combined_risk = min(100.0, combined_risk + 15.0)

    threat_signal = db.query(DeviceThreatSignal).filter(DeviceThreatSignal.user_id == user.id).first()
    threat_boost, threat_warnings = compute_threat_boost_and_warnings(threat_signal)
    combined_explanations = list(m2_result["anomalies"])
    if threat_boost > 0 and not is_verified_biller:
        combined_risk = min(100.0, combined_risk + threat_boost)
        for warning in threat_warnings:
            combined_explanations.append(
                {
                    "code": "MODULE4_THREAT_SIGNAL",
                    "severity": "high",
                    "contribution": round(threat_boost, 2),
                    "explanation": warning,
                }
            )

    if combined_risk <= 29:
        risk_cat = "Low"
    elif combined_risk <= 49:
        risk_cat = "Medium"
    elif combined_risk <= 74:
        risk_cat = "High"
    else:
        risk_cat = "Critical"

    txn.risk_score = Decimal(str(round(combined_risk, 2)))
    txn.risk_category = risk_cat
    txn.risk_explanations_json = json.dumps(combined_explanations)
    txn.velocity_flags_json = json.dumps(velocity_result["flags"])

    # Determine required security action & state
    amt = float(payload.amount)
    demo_otp_preview: Optional[str] = None

    def _issue_demo_otp() -> str:
        code = f"{secrets.randbelow(900000) + 100000}"
        txn.demo_otp_hash = hash_secret(code)
        return code

    if is_verified_biller and not exceeds_limit:
        # Verified biller immediate-payment exception (still requires Demo PIN auth)
        txn.requires_extra_confirmation = False
        txn.requires_otp = False
        transition_state(
            db,
            txn,
            TransactionState.AUTHENTICATION_REQUIRED,
            reason=f"Verified biller '{biller.biller_name}' eligible for immediate-payment exception (Demo PIN required).",
            actor="policy",
        )
    elif risk_cat == "Critical":
        txn.requires_extra_confirmation = True
        txn.requires_otp = True
        demo_otp_preview = _issue_demo_otp()
        txn.hold_reason = (
            "Simulated temporary hold due to Critical risk score. "
            "Requires explicit user confirmation, simulated OTP, and Demo Authorization PIN. "
            "(Prototype only — no real bank funds are held.)"
        )
        transition_state(
            db,
            txn,
            TransactionState.ON_HOLD,
            reason=f"Critical risk ({combined_risk:.1f}/100): placed on temporary simulated hold.",
            actor="policy",
        )
    elif (
        amt > policy.delay_threshold
        and (risk_cat in ("Medium", "High") or velocity_result["is_suspicious"] or recipient_upi not in trusted_upis)
    ):
        txn.requires_extra_confirmation = True
        txn.requires_otp = risk_cat == "High"
        if txn.requires_otp:
            demo_otp_preview = _issue_demo_otp()
        txn.delay_until = datetime.now(timezone.utc) + timedelta(minutes=policy.base_delay_minutes)
        txn.delay_reason = (
            f"Amount ₹{amt:,.2f} exceeds ₹{policy.delay_threshold:,.0f} with elevated risk/context "
            f"({risk_cat}, score {combined_risk:.1f}). Risk-based delay of {policy.base_delay_minutes} minutes applied."
        )
        transition_state(
            db,
            txn,
            TransactionState.DELAYED,
            reason=txn.delay_reason,
            actor="policy",
        )
    elif risk_cat == "High":
        txn.requires_extra_confirmation = True
        txn.requires_otp = True
        demo_otp_preview = _issue_demo_otp()
        transition_state(
            db,
            txn,
            TransactionState.AUTHENTICATION_REQUIRED,
            reason=f"High risk ({combined_risk:.1f}/100): simulated OTP, confirmation, and Demo PIN required.",
            actor="policy",
        )
    elif risk_cat == "Medium" or amt > policy.additional_auth_threshold or exceeds_limit or velocity_result["is_suspicious"]:
        txn.requires_extra_confirmation = True
        txn.requires_otp = False
        reason_parts = []
        if risk_cat == "Medium":
            reason_parts.append(f"Medium risk ({combined_risk:.1f}/100)")
        if amt > policy.additional_auth_threshold:
            reason_parts.append(f"amount > ₹{policy.additional_auth_threshold:,.0f}")
        if exceeds_limit:
            reason_parts.append("limit override requested")
        if velocity_result["is_suspicious"]:
            reason_parts.append("velocity pattern detected")
        transition_state(
            db,
            txn,
            TransactionState.AUTHENTICATION_REQUIRED,
            reason=f"Additional confirmation + Demo PIN required ({', '.join(reason_parts)}).",
            actor="policy",
        )
    else:
        # Low risk normal authentication
        txn.requires_extra_confirmation = False
        txn.requires_otp = False
        transition_state(
            db,
            txn,
            TransactionState.AUTHENTICATION_REQUIRED,
            reason=f"Low risk ({combined_risk:.1f}/100): standard Demo PIN authentication required.",
            actor="policy",
        )

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="SECURED_TXN_INITIATED",
        description=(
            f"Secured txn {txn.id[:8]} to {recipient_upi} (₹{amt:,.2f}) -> state={txn.state}, "
            f"risk={combined_risk:.1f} ({risk_cat})."
        ),
        ip_address=get_client_ip(request),
        status_label="warning" if txn.state in ("ON_HOLD", "DELAYED") else "success",
    )

    # Module 5 real-time alert generation for suspicious/held/delayed/high-risk transactions
    if txn.state in ("ON_HOLD", "DELAYED") or risk_cat in ("Medium", "High", "Critical"):
        severity_map = {"Low": "info", "Medium": "medium", "High": "high", "Critical": "critical"}
        create_security_alert(
            db=db,
            user_id=user.id,
            alert_type=f"TXN_{txn.state}",
            severity=severity_map.get(risk_cat, "medium"),
            title=f"{risk_cat} Risk Transaction ({txn.state}): ₹{amt:,.2f}",
            message=(
                f"Payment to {recipient_upi} scored {combined_risk:.1f}/100. "
                f"{txn.hold_reason or txn.delay_reason or 'Additional verification is required.'}"
            ),
            secured_transaction_id=txn.id,
            can_cancel=True,
        )

    db.commit()
    db.refresh(txn)
    return _to_response(db, txn, demo_otp_preview=demo_otp_preview)


# ---------------------------------------------------------------------------
# Verify & Approve / Release Hold / Cancel
# ---------------------------------------------------------------------------

@router.post("/{txn_id}/verify", response_model=SecuredTransactionResponse)
def verify_and_approve_transaction(
    txn_id: str,
    payload: SecuredTransactionVerifyRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Verify Demo PIN (and confirmation/OTP/override as required) and approve transaction."""
    txn = (
        db.query(SecuredTransaction)
        .filter(SecuredTransaction.id == txn_id, SecuredTransaction.user_id == user.id)
        .first()
    )
    if not txn:
        raise HTTPException(status_code=404, detail="Secured transaction not found.")

    if txn.state in (TransactionState.APPROVED.value, TransactionState.CANCELLED.value, TransactionState.REJECTED.value):
        raise HTTPException(status_code=400, detail=f"Transaction is already in terminal state '{txn.state}'.")

    # Enforce cooling-off delay if DELAYED
    if txn.state == TransactionState.DELAYED.value and txn.delay_until:
        delay_until = _ensure_utc(txn.delay_until)
        if datetime.now(timezone.utc) < delay_until:
            raise HTTPException(
                status_code=409,
                detail=f"Transaction is in a risk-based cooling-off delay until {delay_until.isoformat()}.",
            )

    if not user.demo_pin_hash:
        raise HTTPException(status_code=400, detail="Demo Authorization PIN is not configured in Module 1.")
    if not verify_secret(payload.demo_pin, user.demo_pin_hash):
        log_security_event(
            db=db,
            user_id=user.id,
            event_type="SECURED_TXN_PIN_FAILED",
            description=f"Failed Demo PIN check on secured txn {txn.id[:8]}.",
            ip_address=get_client_ip(request),
            status_label="warning",
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid Demo Authorization PIN.")
    txn.demo_pin_verified = True

    if txn.limit_override_requested and not payload.approve_limit_override:
        raise HTTPException(status_code=400, detail="Explicit limit override approval is required.")
    if txn.limit_override_requested:
        txn.limit_override_approved = True

    if txn.requires_extra_confirmation and not payload.confirm_high_risk:
        raise HTTPException(status_code=400, detail="Explicit user confirmation is required for this risk level.")
    if payload.confirm_high_risk:
        txn.user_confirmed = True

    if txn.requires_otp:
        if not payload.demo_otp or not txn.demo_otp_hash:
            raise HTTPException(status_code=400, detail="Simulated OTP verification is required for this transaction.")
        if not verify_secret(payload.demo_otp, txn.demo_otp_hash):
            raise HTTPException(status_code=401, detail="Invalid simulated OTP.")
        txn.otp_verified = True

    # Deduct mock balance & create Module 1 Transaction record atomically
    sender_account = (
        db.query(MockUpiAccount)
        .filter(MockUpiAccount.user_id == user.id, MockUpiAccount.upi_id == txn.sender_upi_id)
        .first()
    )
    if not sender_account or Decimal(sender_account.balance) < Decimal(txn.amount):
        transition_state(
            db,
            txn,
            TransactionState.REJECTED,
            reason="Insufficient mock UPI balance during final approval.",
            actor="system",
        )
        db.commit()
        raise HTTPException(status_code=400, detail="Insufficient mock UPI balance.")

    sender_account.balance = Decimal(sender_account.balance) - Decimal(txn.amount)
    m1_txn = Transaction(
        user_id=user.id,
        sender_upi_id=txn.sender_upi_id,
        recipient_upi_id=txn.recipient_upi_id,
        recipient_name=txn.recipient_name,
        amount=txn.amount,
        note=txn.note,
        status="completed",
        risk_score=txn.risk_score,
        risk_flags=json.dumps([a["code"] for a in json.loads(txn.risk_explanations_json or "[]")]),
        pin_verified=True,
    )
    db.add(m1_txn)
    db.flush()
    txn.module1_transaction_id = m1_txn.id

    transition_state(
        db,
        txn,
        TransactionState.APPROVED,
        reason="All required risk-based checks and Demo PIN verification succeeded.",
        actor="user",
    )
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="SECURED_TXN_APPROVED",
        description=f"Secured txn {txn.id[:8]} approved (₹{float(txn.amount):,.2f} to {txn.recipient_upi_id}).",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(txn)
    return _to_response(db, txn)


@router.post("/{txn_id}/cancel", response_model=SecuredTransactionResponse)
def cancel_secured_transaction(
    txn_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Cancel a non-terminal secured transaction."""
    txn = (
        db.query(SecuredTransaction)
        .filter(SecuredTransaction.id == txn_id, SecuredTransaction.user_id == user.id)
        .first()
    )
    if not txn:
        raise HTTPException(status_code=404, detail="Secured transaction not found.")
    try:
        transition_state(
            db,
            txn,
            TransactionState.CANCELLED,
            reason="Transaction cancelled by user.",
            actor="user",
        )
    except InvalidStateTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="SECURED_TXN_CANCELLED",
        description=f"Secured txn {txn.id[:8]} cancelled by user.",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(txn)
    return _to_response(db, txn)


@router.get("/{txn_id}", response_model=SecuredTransactionResponse)
def get_secured_transaction(
    txn_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Fetch a secured transaction with its full state transition audit trail."""
    txn = (
        db.query(SecuredTransaction)
        .filter(SecuredTransaction.id == txn_id, SecuredTransaction.user_id == user.id)
        .first()
    )
    if not txn:
        raise HTTPException(status_code=404, detail="Secured transaction not found.")
    return _to_response(db, txn)


@router.get("", response_model=List[SecuredTransactionResponse])
def list_secured_transactions(
    state: Optional[str] = None,
    limit: int = 50,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List user's secured transactions with optional state filter."""
    safe_limit = min(max(limit, 1), 100)
    query = db.query(SecuredTransaction).filter(SecuredTransaction.user_id == user.id)
    if state:
        query = query.filter(SecuredTransaction.state == state.upper())
    rows = query.order_by(SecuredTransaction.created_at.desc()).limit(safe_limit).all()
    return [_to_response(db, r) for r in rows]


# ---------------------------------------------------------------------------
# Limit Increase Request with Confirmation + Cooling-Off Delay
# ---------------------------------------------------------------------------

@router.post("/limits/request-increase", response_model=LimitIncreaseRequestResponse, status_code=status.HTTP_201_CREATED)
def request_limit_increase(
    payload: LimitIncreaseRequestCreate,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Request a transaction limit increase; requires confirmation and cooling-off delay."""
    if not payload.confirmed_by_user:
        raise HTTPException(
            status_code=400,
            detail="Explicit confirmation (confirmed_by_user=true) is required to request a limit increase.",
        )

    cooling_until = datetime.now(timezone.utc) + timedelta(
        minutes=policy.limit_increase_cooling_off_minutes
    )
    req = LimitChangeRequest(
        user_id=user.id,
        requested_daytime_limit=payload.requested_daytime_limit,
        requested_nighttime_limit=payload.requested_nighttime_limit,
        requested_max_single=payload.requested_max_single,
        status="PENDING_COOLING_OFF",
        confirmed_by_user=True,
        cooling_off_until=cooling_until,
    )
    db.add(req)
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="LIMIT_INCREASE_REQUESTED",
        description=f"Limit increase requested; cooling-off until {cooling_until.isoformat()}.",
        ip_address=get_client_ip(request),
        status_label="warning",
    )
    db.commit()
    db.refresh(req)
    return req


@router.post("/limits/apply/{request_id}", response_model=LimitIncreaseRequestResponse)
def apply_limit_increase(
    request_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Apply a limit increase request only after the cooling-off delay has elapsed."""
    req = (
        db.query(LimitChangeRequest)
        .filter(LimitChangeRequest.id == request_id, LimitChangeRequest.user_id == user.id)
        .first()
    )
    if not req:
        raise HTTPException(status_code=404, detail="Limit increase request not found.")
    if req.status != "PENDING_COOLING_OFF":
        raise HTTPException(status_code=400, detail=f"Request is already '{req.status}'.")

    cooling_until = _ensure_utc(req.cooling_off_until)
    if datetime.now(timezone.utc) < cooling_until:
        raise HTTPException(
            status_code=409,
            detail=f"Cooling-off period active until {cooling_until.isoformat()}.",
        )

    limits = db.query(TransactionLimitConfig).filter(TransactionLimitConfig.user_id == user.id).first()
    if not limits:
        limits = TransactionLimitConfig(user_id=user.id)
        db.add(limits)

    limits.daytime_limit = req.requested_daytime_limit
    limits.nighttime_limit = req.requested_nighttime_limit
    limits.max_single_transaction = req.requested_max_single
    req.status = "APPLIED"
    req.applied_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(req)
    return req
