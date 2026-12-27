"""FastAPI router for KavachUPI Module 2: AI Behaviour Analysis Engine."""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional, Set

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_client_ip, get_current_user, log_security_event
from app.ml.engine import BehaviourAnalysisEngine
from app.ml.synthetic_data import generate_normal_history
from app.models import (
    Recipient,
    Transaction,
    TransactionRiskAssessment,
    User,
    UserBehaviourProfile,
)
from app.schemas import (
    BehaviourBuildRequest,
    BehaviourProfileResponse,
    RiskAssessmentResponse,
    TransactionAnalyzeRequest,
)

router = APIRouter(prefix="/api/v1/behaviour", tags=["Module 2: AI Behaviour Analysis"])

engine = BehaviourAnalysisEngine()


def _load_user_transactions(db: Session, user_id: str) -> List[Dict[str, Any]]:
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


def _load_trusted_upi_ids(db: Session, user_id: str) -> Set[str]:
    rows = (
        db.query(Recipient.upi_id)
        .filter(Recipient.user_id == user_id, Recipient.is_trusted.is_(True))
        .all()
    )
    return {r[0].strip().lower() for r in rows}


def _profile_row_to_response(row: UserBehaviourProfile) -> BehaviourProfileResponse:
    return BehaviourProfileResponse(
        user_id=row.user_id,
        transaction_count=row.transaction_count,
        avg_amount=float(row.avg_amount),
        median_amount=float(row.median_amount),
        std_amount=float(row.std_amount),
        daily_frequency=float(row.daily_frequency),
        weekly_frequency=float(row.weekly_frequency),
        avg_interval_minutes=float(row.avg_interval_minutes),
        median_interval_minutes=float(row.median_interval_minutes),
        top_recipients=json.loads(row.top_recipients_json or "[]"),
        normal_hours=json.loads(row.normal_hours_json or "[]"),
        hour_distribution=json.loads(row.hour_distribution_json or "{}"),
        common_amounts=json.loads(row.common_amounts_json or "[]"),
        model_mode=row.model_mode,
        model_version=row.model_version,
        profile_window_start=row.profile_window_start,
        profile_window_end=row.profile_window_end,
        updated_at=row.updated_at,
    )


def _assessment_row_to_response(
    row: TransactionRiskAssessment,
    history_count_used: Optional[int] = None,
) -> RiskAssessmentResponse:
    return RiskAssessmentResponse(
        id=row.id,
        transaction_id=row.transaction_id,
        recipient_upi_id=row.recipient_upi_id,
        amount=float(row.amount),
        transaction_hour=row.transaction_hour,
        risk_score=float(row.risk_score),
        risk_category=row.risk_category,
        detection_mode=row.detection_mode,
        ml_anomaly_flag=row.ml_anomaly_flag,
        ml_raw_score=float(row.ml_raw_score) if row.ml_raw_score is not None else None,
        anomalies=json.loads(row.anomalies_json or "[]"),
        recommended_action=row.recommended_action,
        features=json.loads(row.features_json or "{}"),
        history_count_used=history_count_used,
        created_at=row.created_at,
    )


def _upsert_behaviour_profile(
    db: Session,
    user_id: str,
    build_result: Dict[str, Any],
) -> UserBehaviourProfile:
    prof = build_result["profile"]
    row = (
        db.query(UserBehaviourProfile)
        .filter(UserBehaviourProfile.user_id == user_id)
        .first()
    )
    if not row:
        row = UserBehaviourProfile(user_id=user_id)
        db.add(row)

    row.transaction_count = prof["transaction_count"]
    row.avg_amount = prof["avg_amount"]
    row.median_amount = prof["median_amount"]
    row.std_amount = prof["std_amount"]
    row.daily_frequency = prof["daily_frequency"]
    row.weekly_frequency = prof["weekly_frequency"]
    row.avg_interval_minutes = prof["avg_interval_minutes"]
    row.median_interval_minutes = prof["median_interval_minutes"]
    row.top_recipients_json = json.dumps(prof["top_recipients"])
    row.normal_hours_json = json.dumps(prof["normal_hours"])
    row.hour_distribution_json = json.dumps(prof["hour_distribution"])
    row.common_amounts_json = json.dumps(prof["common_amounts"])
    row.model_mode = build_result["model_mode"]
    row.model_version = build_result["model_version"]
    row.model_path = build_result["model_path"]
    row.profile_window_start = prof["profile_window_start"]
    row.profile_window_end = prof["profile_window_end"]
    return row


@router.post("/profile/build", response_model=BehaviourProfileResponse, status_code=status.HTTP_201_CREATED)
def build_behaviour_profile(
    payload: BehaviourBuildRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Build the authenticated user's behavioural profile and train Isolation Forest if enough data exists."""
    txns = _load_user_transactions(db, user.id)
    trusted_upis = _load_trusted_upi_ids(db, user.id)

    if not txns and payload.include_synthetic_if_empty:
        txns = generate_normal_history(count=payload.synthetic_count, seed=42)

    build_result = engine.build_and_train(
        user_id=user.id,
        transactions=txns,
        trusted_upi_ids=trusted_upis,
        persist_model=True,
    )
    row = _upsert_behaviour_profile(db, user.id, build_result)

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="BEHAVIOUR_PROFILE_BUILT",
        description=(
            f"Built behavioural profile from {len(txns)} transaction(s) "
            f"using mode '{build_result['model_mode']}'."
        ),
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(row)
    return _profile_row_to_response(row)


@router.get("/profile", response_model=BehaviourProfileResponse)
def get_behaviour_profile(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve the authenticated user's latest behavioural profile."""
    row = (
        db.query(UserBehaviourProfile)
        .filter(UserBehaviourProfile.user_id == user.id)
        .first()
    )
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Behaviour profile has not been built yet. Call POST /api/v1/behaviour/profile/build first.",
        )
    return _profile_row_to_response(row)


@router.put("/profile/update", response_model=BehaviourProfileResponse)
def update_behaviour_profile(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Recompute behavioural profile and retrain Isolation Forest from latest Module 1 transaction history."""
    txns = _load_user_transactions(db, user.id)
    trusted_upis = _load_trusted_upi_ids(db, user.id)

    build_result = engine.build_and_train(
        user_id=user.id,
        transactions=txns,
        trusted_upi_ids=trusted_upis,
        persist_model=True,
    )
    row = _upsert_behaviour_profile(db, user.id, build_result)

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="BEHAVIOUR_PROFILE_UPDATED",
        description=(
            f"Updated behavioural profile from {len(txns)} transaction(s) "
            f"using mode '{build_result['model_mode']}'."
        ),
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(row)
    return _profile_row_to_response(row)


@router.post("/analyze", response_model=RiskAssessmentResponse, status_code=status.HTTP_201_CREATED)
def analyze_transaction_risk(
    payload: TransactionAnalyzeRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Analyse an individual transaction (existing or candidate) and persist its risk assessment."""
    txns = _load_user_transactions(db, user.id)
    trusted_upis = _load_trusted_upi_ids(db, user.id)

    cand_time = payload.timestamp or datetime.now(timezone.utc)
    if cand_time.tzinfo is None:
        cand_time = cand_time.replace(tzinfo=timezone.utc)

    linked_txn: Optional[Transaction] = None
    if payload.transaction_id:
        linked_txn = (
            db.query(Transaction)
            .filter(Transaction.id == payload.transaction_id, Transaction.user_id == user.id)
            .first()
        )

    candidate = {
        "id": payload.transaction_id,
        "recipient_upi_id": payload.recipient_upi_id,
        "recipient_name": payload.recipient_name or payload.recipient_upi_id.split("@")[0],
        "amount": float(payload.amount),
        "created_at": cand_time,
    }

    profile_row = (
        db.query(UserBehaviourProfile)
        .filter(UserBehaviourProfile.user_id == user.id)
        .first()
    )
    profile_dict: Optional[Dict[str, Any]] = None
    pipeline = None
    if profile_row and profile_row.transaction_count > 0:
        profile_dict = {
            "transaction_count": profile_row.transaction_count,
            "avg_amount": float(profile_row.avg_amount),
            "median_amount": float(profile_row.median_amount),
            "std_amount": float(profile_row.std_amount),
            "daily_frequency": float(profile_row.daily_frequency),
            "weekly_frequency": float(profile_row.weekly_frequency),
            "avg_interval_minutes": float(profile_row.avg_interval_minutes),
            "median_interval_minutes": float(profile_row.median_interval_minutes),
            "top_recipients": json.loads(profile_row.top_recipients_json or "[]"),
            "normal_hours": json.loads(profile_row.normal_hours_json or "[]"),
            "hour_distribution": json.loads(profile_row.hour_distribution_json or "{}"),
            "common_amounts": json.loads(profile_row.common_amounts_json or "[]"),
        }
        pipeline = engine.load_model(user.id, profile_row.model_path)

    result = engine.analyze_transaction(
        candidate=candidate,
        prior_history=txns,
        profile=profile_dict,
        trusted_upi_ids=trusted_upis,
        pipeline=pipeline,
        user_id=user.id,
    )

    assessment = TransactionRiskAssessment(
        user_id=user.id,
        transaction_id=linked_txn.id if linked_txn else None,
        recipient_upi_id=payload.recipient_upi_id,
        amount=payload.amount,
        transaction_hour=cand_time.hour,
        risk_score=result["risk_score"],
        risk_category=result["risk_category"],
        detection_mode=result["detection_mode"],
        ml_anomaly_flag=result["ml_anomaly_flag"],
        ml_raw_score=result["ml_raw_score"],
        anomalies_json=json.dumps(result["anomalies"]),
        recommended_action=result["recommended_action"],
        features_json=json.dumps(result["features"]),
    )
    db.add(assessment)

    # Also enrich Module 1 Transaction record if linked
    if linked_txn:
        linked_txn.risk_score = result["risk_score"]
        linked_txn.risk_flags = json.dumps([a["code"] for a in result["anomalies"]])

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="RISK_ASSESSED",
        description=(
            f"Risk score {result['risk_score']} ({result['risk_category']}) for "
            f"₹{float(payload.amount):,.2f} to {payload.recipient_upi_id}."
        ),
        ip_address=get_client_ip(request),
        status_label="warning" if result["risk_category"] in ("High", "Critical") else "success",
    )
    db.commit()
    db.refresh(assessment)
    return _assessment_row_to_response(assessment, history_count_used=result["history_count_used"])


@router.get("/risk-history", response_model=List[RiskAssessmentResponse])
def get_risk_history(
    risk_category: Optional[str] = None,
    limit: int = 50,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve the authenticated user's transaction risk assessment history."""
    safe_limit = min(max(limit, 1), 100)
    query = db.query(TransactionRiskAssessment).filter(
        TransactionRiskAssessment.user_id == user.id
    )
    if risk_category:
        query = query.filter(TransactionRiskAssessment.risk_category == risk_category)
    rows = query.order_by(TransactionRiskAssessment.created_at.desc()).limit(safe_limit).all()
    return [_assessment_row_to_response(r) for r in rows]
