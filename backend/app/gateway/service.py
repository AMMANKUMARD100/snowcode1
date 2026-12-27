"""Core business logic for KavachUPI Registered Recipient Lookup & One-Hour Protected Payment Gateway.

Integrates with:
- Module 1: Users, MockUpiAccount, Recipient (saved contacts), TransactionLimitConfig, Demo PIN, Transaction
- Module 2: BehaviourAnalysisEngine (risk score & anomalies)
- Module 3: Velocity detection
- Module 4: DeviceThreatSignal (scam/call/screen-share boosts)
- Module 5: SecurityAlert, SecurityActivityLog, Admin RBAC, SSE live events
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set

from fastapi import HTTPException, status
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.gateway.events import event_hub
from app.ml.engine import BehaviourAnalysisEngine
from app.models import (
    BillDocument,
    DeviceThreatSignal,
    GatewayAuditLog,
    GatewayComplaint,
    GatewayPayment,
    GatewayReversal,
    MockUpiAccount,
    Recipient,
    Transaction,
    TransactionLimitConfig,
    User,
)
from app.routers.alerts_recovery import create_security_alert
from app.routers.threats import compute_threat_boost_and_warnings
from app.security import verify_secret
from app.security_engine.config import DEFAULT_SECURITY_POLICY
from app.security_engine.velocity import detect_velocity_anomalies

FAST_TRACK_THRESHOLD = Decimal("10000.00")
GATEWAY_DELAY_MINUTES = 60

ml_engine = BehaviourAnalysisEngine()

# Simple in-memory per-user rate limiter for recipient phone lookups (20 req / 60s)
_LOOKUP_LOCK = threading.Lock()
_LOOKUP_TIMESTAMPS: Dict[str, List[float]] = defaultdict(list)
LOOKUP_RATE_LIMIT_MAX = 20
LOOKUP_RATE_LIMIT_WINDOW_S = 60.0


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_phone(raw_phone: str) -> str:
    digits = re.sub(r"\D", "", raw_phone or "")
    if len(digits) < 10 or len(digits) > 15:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enter a valid 10 to 15 digit mobile number.",
        )
    return digits


def mask_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone or "")
    if len(digits) <= 4:
        return "XXXX"
    return f"{'X' * (len(digits) - 4)}{digits[-4:]}"


def _is_daytime(hour: int, start_hour: int, end_hour: int) -> bool:
    if start_hour <= end_hour:
        return start_hour <= hour < end_hour
    return hour >= start_hour or hour < end_hour


def enforce_lookup_rate_limit(user_id: str) -> None:
    now = time.monotonic()
    with _LOOKUP_LOCK:
        stamps = [t for t in _LOOKUP_TIMESTAMPS[user_id] if (now - t) < LOOKUP_RATE_LIMIT_WINDOW_S]
        if len(stamps) >= LOOKUP_RATE_LIMIT_MAX:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many recipient lookup attempts. Please wait a minute and try again.",
            )
        stamps.append(now)
        _LOOKUP_TIMESTAMPS[user_id] = stamps


def find_registered_user_by_phone(db: Session, raw_phone: str) -> Optional[User]:
    digits = normalize_phone(raw_phone)
    # Match exact digits or last 10 digits (to handle +91 prefixes cleanly)
    candidates = db.query(User).filter(User.is_active.is_(True)).all()
    tail10 = digits[-10:]
    for u in candidates:
        u_digits = re.sub(r"\D", "", u.phone or "")
        if u_digits == digits or (len(u_digits) >= 10 and u_digits[-10:] == tail10):
            return u
    return None


def get_active_limit_status(db: Session, user: User) -> Dict[str, Any]:
    """Return server local time window (daytime/night-time) and active limits for Protected Pay UI."""
    local_now = datetime.now()
    limits = db.query(TransactionLimitConfig).filter(TransactionLimitConfig.user_id == user.id).first()
    if not limits:
        limits = TransactionLimitConfig(user_id=user.id)
        db.add(limits)
        db.commit()
        db.refresh(limits)
    is_day = _is_daytime(local_now.hour, limits.daytime_start_hour, limits.daytime_end_hour)
    time_window_limit = float(limits.daytime_limit if is_day else limits.nighttime_limit)
    known_limit = float(limits.known_contact_limit)
    unknown_limit = float(limits.unknown_contact_limit)
    used_today = float(_today_outgoing_total(db, user.id))
    return {
        "server_local_time": local_now.strftime("%H:%M:%S"),
        "server_local_hour": local_now.hour,
        "window": "daytime" if is_day else "night-time",
        "active_limit": time_window_limit,
        "known_contact_limit": known_limit,
        "unknown_contact_limit": unknown_limit,
        "applicable_unknown_limit": min(unknown_limit, time_window_limit),
        "daytime_limit": float(limits.daytime_limit),
        "nighttime_limit": float(limits.nighttime_limit),
        "daytime_start_hour": limits.daytime_start_hour,
        "daytime_end_hour": limits.daytime_end_hour,
        "max_single_transaction": float(limits.max_single_transaction),
        "daily_limit": float(getattr(limits, "daily_limit", 100000.0)),
        "used_today": used_today,
    }


def get_saved_contacts_with_verification(db: Session, user: User) -> List[Dict[str, Any]]:
    """Return sender's saved contacts enriched with registered KavachUPI verified name & masked phone."""
    saved = (
        db.query(Recipient)
        .filter(Recipient.user_id == user.id)
        .order_by(Recipient.is_trusted.desc(), Recipient.name.asc())
        .all()
    )
    out: List[Dict[str, Any]] = []
    for rec in saved:
        acc = db.query(MockUpiAccount).filter(MockUpiAccount.upi_id == rec.upi_id.lower()).first()
        reg_user = db.query(User).filter(User.id == acc.user_id).first() if acc else None
        out.append(
            {
                "id": rec.id,
                "saved_label": rec.name,
                "nickname": rec.nickname,
                "upi_id": rec.upi_id,
                "is_trusted": rec.is_trusted,
                "custom_limit": float(rec.custom_limit) if rec.custom_limit is not None else None,
                "is_registered": reg_user is not None,
                "verified_name": reg_user.full_name if reg_user else None,
                "phone": reg_user.phone if reg_user else None,
                "masked_phone": mask_phone(reg_user.phone) if reg_user else None,
            }
        )
    return out


def lookup_recipient(db: Session, sender: User, raw_phone: str) -> Dict[str, Any]:
    enforce_lookup_rate_limit(sender.id)
    target = find_registered_user_by_phone(db, raw_phone)
    if not target:
        return {
            "registered": False,
            "recipient_classification": "UNREGISTERED",
            "message": "Recipient is not registered on KavachUPI",
            "verified_name": None,
            "masked_phone": None,
            "upi_id": None,
            "is_saved_contact": False,
            "is_trusted_contact": False,
            "recipient_id": None,
            "fast_track_eligible_up_to": None,
        }

    primary_acc = (
        db.query(MockUpiAccount)
        .filter(MockUpiAccount.user_id == target.id)
        .order_by(MockUpiAccount.is_primary.desc(), MockUpiAccount.created_at.asc())
        .first()
    )
    upi_id = primary_acc.upi_id if primary_acc else None

    saved = None
    if upi_id:
        saved = (
            db.query(Recipient)
            .filter(Recipient.user_id == sender.id, Recipient.upi_id == upi_id.lower())
            .first()
        )
    if not saved:
        saved = (
            db.query(Recipient)
            .filter(Recipient.user_id == sender.id, Recipient.registered_user_id == target.id)
            .first()
        )

    is_saved = saved is not None
    limits = db.query(TransactionLimitConfig).filter(TransactionLimitConfig.user_id == sender.id).first()
    local_now = datetime.now()
    applicable_limit = None
    if limits:
        if is_saved:
            applicable_limit = float(limits.known_contact_limit)
        else:
            is_day = _is_daytime(local_now.hour, limits.daytime_start_hour, limits.daytime_end_hour)
            tw_limit = float(limits.daytime_limit if is_day else limits.nighttime_limit)
            applicable_limit = min(float(limits.unknown_contact_limit), tw_limit)

    return {
        "registered": True,
        "recipient_classification": "KNOWN" if is_saved else "UNKNOWN",
        "message": "Verified KavachUPI registered recipient",
        "recipient_id": target.id,
        "verified_name": target.full_name,
        "masked_phone": mask_phone(target.phone),
        "upi_id": upi_id,
        "is_saved_contact": is_saved,
        "is_trusted_contact": bool(saved.is_trusted) if saved else False,
        "custom_limit": float(saved.custom_limit) if (saved and saved.custom_limit is not None) else None,
        "applicable_limit": applicable_limit,
        "fast_track_eligible_up_to": applicable_limit,
    }


def _audit(
    db: Session,
    payment_id: str,
    event_type: str,
    from_status: Optional[str],
    to_status: str,
    details: str,
    actor_id: Optional[str] = None,
    actor_role: str = "system",
) -> None:
    db.add(
        GatewayAuditLog(
            gateway_payment_id=payment_id,
            actor_id=actor_id,
            actor_role=actor_role,
            event_type=event_type,
            from_status=from_status,
            to_status=to_status,
            details=details[:500],
        )
    )


def _today_outgoing_total(db: Session, user_id: str) -> Decimal:
    now = datetime.now(timezone.utc)
    start_of_day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    gw_sum = (
        db.query(func.coalesce(func.sum(GatewayPayment.amount), 0))
        .filter(
            GatewayPayment.sender_id == user_id,
            GatewayPayment.status.in_(["PENDING_RELEASE", "COMPLAINT_PENDING", "COMPLETED"]),
            GatewayPayment.created_at >= start_of_day,
        )
        .scalar()
    )
    return Decimal(str(gw_sum or 0))


def serialize_payment(db: Session, p: GatewayPayment) -> Dict[str, Any]:
    complaint = db.query(GatewayComplaint).filter(GatewayComplaint.gateway_payment_id == p.id).first()
    reversal = db.query(GatewayReversal).filter(GatewayReversal.gateway_payment_id == p.id).first()
    bill = (
        db.query(BillDocument).filter(BillDocument.id == p.bill_document_id).first()
        if p.bill_document_id
        else None
    )
    audits = (
        db.query(GatewayAuditLog)
        .filter(GatewayAuditLog.gateway_payment_id == p.id)
        .order_by(GatewayAuditLog.created_at.asc())
        .all()
    )
    now = datetime.now(timezone.utc)
    seconds_remaining = 0
    if p.status == "PENDING_RELEASE" and p.release_at:
        seconds_remaining = max(0, int((_ensure_utc(p.release_at) - now).total_seconds()))

    return {
        "id": p.id,
        "idempotency_key": p.idempotency_key,
        "sender_id": p.sender_id,
        "sender_upi_id": p.sender_upi_id,
        "recipient_id": p.recipient_id,
        "recipient_upi_id": p.recipient_upi_id,
        "recipient_verified_name": p.recipient_verified_name,
        "recipient_masked_phone": p.recipient_masked_phone,
        "amount": float(p.amount),
        "note": p.note,
        "is_saved_contact": p.is_saved_contact,
        "payment_type": p.payment_type,
        "bill_document_id": p.bill_document_id,
        "bill_verification_status": bill.verification_status if bill else None,
        "gateway_mode": p.gateway_mode,
        "status": p.status,
        "release_at": p.release_at.isoformat() if p.release_at else None,
        "released_at": p.released_at.isoformat() if p.released_at else None,
        "seconds_remaining": seconds_remaining,
        "risk_score": float(p.risk_score) if p.risk_score is not None else None,
        "risk_category": p.risk_category,
        "risk_explanations": json.loads(p.risk_explanations_json or "[]"),
        "velocity_flags": json.loads(p.velocity_flags_json or "[]"),
        "decision_reason": p.decision_reason,
        "demo_pin_verified": p.demo_pin_verified,
        "sender_txn_id": p.sender_txn_id,
        "complaint": {
            "id": complaint.id,
            "category": complaint.category,
            "description": complaint.description,
            "evidence_note": complaint.evidence_note,
            "status": complaint.status,
            "resolution_note": complaint.resolution_note,
            "created_at": complaint.created_at.isoformat(),
            "resolved_at": complaint.resolved_at.isoformat() if complaint.resolved_at else None,
        }
        if complaint
        else None,
        "reversal": {
            "id": reversal.id,
            "amount": float(reversal.amount),
            "reason": reversal.reason,
            "created_at": reversal.created_at.isoformat(),
        }
        if reversal
        else None,
        "audit_trail": [
            {
                "event_type": a.event_type,
                "from_status": a.from_status,
                "to_status": a.to_status,
                "actor_role": a.actor_role,
                "details": a.details,
                "created_at": a.created_at.isoformat(),
            }
            for a in audits
        ],
        "created_at": p.created_at.isoformat(),
        "updated_at": p.updated_at.isoformat(),
        "prototype_notice": (
            "SIMULATED PROTECTED GATEWAY: Holds, releases, and reversals operate on simulated "
            "balances only. Real UPI debiting and fund holds require an authorised payment provider."
        ),
    }


def initiate_gateway_payment(
    db: Session,
    sender: User,
    recipient_phone: str,
    amount: Decimal,
    demo_pin: str,
    idempotency_key: str,
    note: Optional[str] = None,
    payment_type: str = "STANDARD",
    bill_document_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute full registered-recipient verification, risk analysis, decision engine & atomic debit."""
    # Idempotency check
    existing = db.query(GatewayPayment).filter(GatewayPayment.idempotency_key == idempotency_key).first()
    if existing:
        if existing.sender_id != sender.id:
            raise HTTPException(status_code=409, detail="Idempotency key already used by another account.")
        return serialize_payment(db, existing)

    if getattr(sender, "is_frozen", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your simulated account is frozen. Unfreeze it before making payments.",
        )

    # 1. Verify Demo Authorization PIN (never bypassable)
    if not sender.demo_pin_hash:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Configure a Demo Authorization PIN in Security Settings first.",
        )
    if not verify_secret(demo_pin, sender.demo_pin_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Demo Authorization PIN.",
        )

    # 2. Verify recipient is registered on KavachUPI (never trust sender-entered name)
    recipient_user = find_registered_user_by_phone(db, recipient_phone)
    if not recipient_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient is not registered on KavachUPI",
        )
    if recipient_user.id == sender.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot send a protected gateway payment to your own account.",
        )

    sender_acc = (
        db.query(MockUpiAccount)
        .filter(MockUpiAccount.user_id == sender.id)
        .order_by(MockUpiAccount.is_primary.desc(), MockUpiAccount.created_at.asc())
        .first()
    )
    recipient_acc = (
        db.query(MockUpiAccount)
        .filter(MockUpiAccount.user_id == recipient_user.id)
        .order_by(MockUpiAccount.is_primary.desc(), MockUpiAccount.created_at.asc())
        .first()
    )
    if not sender_acc or not recipient_acc:
        raise HTTPException(status_code=400, detail="Sender or recipient mock UPI account is missing.")

    # 3. Check saved contact status
    saved_contact = (
        db.query(Recipient)
        .filter(
            Recipient.user_id == sender.id,
            (Recipient.upi_id == recipient_acc.upi_id.lower())
            | (Recipient.registered_user_id == recipient_user.id),
        )
        .first()
    )
    is_saved = saved_contact is not None

    # 4. Retrieve EXISTING limit settings (no hardcoded ₹5,000 / ₹10,000 / ₹20,000 thresholds)
    #    - KNOWN recipients (registered + saved) ALWAYS use `known_contact_limit`.
    #    - UNKNOWN recipients (registered + unsaved) ALWAYS use `unknown_contact_limit`
    #      combined with the existing daytime/night-time setting.
    now = datetime.now(timezone.utc)
    local_hour = datetime.now().hour
    limits = db.query(TransactionLimitConfig).filter(TransactionLimitConfig.user_id == sender.id).first()
    if not limits:
        limits = TransactionLimitConfig(user_id=sender.id)
        db.add(limits)
        db.flush()

    if amount > Decimal(str(limits.max_single_transaction)):
        raise HTTPException(
            status_code=400,
            detail=f"Amount exceeds your maximum single transaction limit of ₹{limits.max_single_transaction}.",
        )
    daily_cap = Decimal(str(getattr(limits, "daily_limit", Decimal("100000.00"))))
    used_today = _today_outgoing_total(db, sender.id)
    if used_today + amount > daily_cap:
        raise HTTPException(
            status_code=400,
            detail=f"Amount exceeds your daily transaction ceiling of ₹{daily_cap} (used today: ₹{used_today}).",
        )
    if is_saved and saved_contact.custom_limit is not None:
        if amount > Decimal(str(saved_contact.custom_limit)):
            raise HTTPException(
                status_code=400,
                detail=f"Amount exceeds your custom limit for {saved_contact.name} of ₹{saved_contact.custom_limit}.",
            )

    is_day = _is_daytime(local_hour, limits.daytime_start_hour, limits.daytime_end_hour)
    window_name = "daytime" if is_day else "night-time"
    if is_saved:
        recipient_classification = "KNOWN"
        applicable_limit = Decimal(str(limits.known_contact_limit))
        limit_label = "Known Recipient Limit"
    else:
        recipient_classification = "UNKNOWN"
        unknown_base_limit = Decimal(str(limits.unknown_contact_limit))
        time_window_limit = Decimal(str(limits.daytime_limit if is_day else limits.nighttime_limit))
        applicable_limit = min(unknown_base_limit, time_window_limit)
        limit_label = f"Unknown Recipient Limit ({window_name})"

    # 5. Strict Bill Payment verification & LOCKED extracted amount enforcement (never trust frontend amount!)
    bill_verified = False
    if payment_type == "BILL_PAYMENT":
        if not bill_document_id:
            raise HTTPException(status_code=400, detail="bill_document_id is required for BILL_PAYMENT.")
        bill = (
            db.query(BillDocument)
            .filter(BillDocument.id == bill_document_id, BillDocument.user_id == sender.id)
            .first()
        )
        if not bill:
            raise HTTPException(status_code=404, detail="Bill document not found.")
        if bill.verification_status == "REJECTED":
            raise HTTPException(status_code=400, detail=f"Bill payment rejected: {bill.notes}")
        if bill.verification_status != "VERIFIED":
            raise HTTPException(
                status_code=400,
                detail=f"Bill cannot be paid automatically because status is '{bill.verification_status}'. {bill.notes}",
            )
        if bill.recipient_user_id and bill.recipient_user_id != recipient_user.id:
            raise HTTPException(
                status_code=400,
                detail="Recipient mismatch: cannot pay a bill verified for a different recipient account.",
            )
        # Note: recipient business name matching is OPTIONAL per user policy;
        # we still record recipient_name_matched in the audit/checks without blocking payment.
        if bill.total_amount is None or Decimal(str(bill.total_amount)) <= 0:
            raise HTTPException(
                status_code=400,
                detail="Bill amount could not be extracted reliably. Cannot process payment.",
            )
        locked_amount = Decimal(str(bill.total_amount))
        if Decimal(str(amount)).quantize(Decimal("0.01")) != locked_amount.quantize(Decimal("0.01")):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Payment amount is strictly locked to the extracted bill amount of ₹{locked_amount:,.2f}. "
                    f"Submitted ₹{Decimal(str(amount)):,.2f} is not allowed (no partial or excess bill payment)."
                ),
            )
        bill_verified = True

    # 6. Existing AI risk engine (Module 2) + Velocity (Module 3) + Scam/Device Threats (Module 4)
    hist_rows = (
        db.query(Transaction)
        .filter(Transaction.user_id == sender.id)
        .order_by(Transaction.created_at.asc())
        .all()
    )
    history = [
        {
            "id": r.id,
            "recipient_upi_id": r.recipient_upi_id,
            "recipient_name": r.recipient_name,
            "amount": float(r.amount),
            "created_at": r.created_at,
        }
        for r in hist_rows
    ]
    trusted_upis: Set[str] = {
        r[0].strip().lower()
        for r in db.query(Recipient.upi_id)
        .filter(Recipient.user_id == sender.id, Recipient.is_trusted.is_(True))
        .all()
    }
    known_upis = trusted_upis | {str(t["recipient_upi_id"]).strip().lower() for t in history}

    m2 = ml_engine.analyze_transaction(
        candidate={
            "id": idempotency_key,
            "recipient_upi_id": recipient_acc.upi_id,
            "recipient_name": recipient_user.full_name,
            "amount": float(amount),
            "created_at": now,
        },
        prior_history=history,
        trusted_upi_ids=trusted_upis,
        user_id=sender.id,
    )

    recent_gw = (
        db.query(GatewayPayment)
        .filter(GatewayPayment.sender_id == sender.id)
        .all()
    )
    gw_txn_ids = {g.sender_txn_id for g in recent_gw if g.sender_txn_id}
    dedup_history = [h for h in history if h["id"] not in gw_txn_ids]
    vel_source = dedup_history + [
        {
            "recipient_upi_id": g.recipient_upi_id,
            "amount": float(g.amount),
            "created_at": g.created_at,
        }
        for g in recent_gw
    ]
    velocity = detect_velocity_anomalies(
        candidate_amount=float(amount),
        candidate_recipient_upi=recipient_acc.upi_id,
        candidate_time=now,
        recent_transactions=vel_source,
        known_recipients=known_upis,
        policy=DEFAULT_SECURITY_POLICY,
    )

    risk_score = float(m2["risk_score"])
    explanations = list(m2["anomalies"])
    if velocity["is_suspicious"]:
        risk_score = min(100.0, risk_score + 15.0)

    signal = db.query(DeviceThreatSignal).filter(DeviceThreatSignal.user_id == sender.id).first()
    threat_boost, threat_warnings = compute_threat_boost_and_warnings(signal)
    if threat_boost > 0:
        risk_score = min(100.0, risk_score + threat_boost)
        for w in threat_warnings:
            explanations.append(
                {
                    "code": "MODULE4_THREAT_SIGNAL",
                    "severity": "high",
                    "contribution": round(threat_boost, 2),
                    "explanation": w,
                }
            )

    if risk_score <= 29:
        risk_cat = "Low"
    elif risk_score <= 49:
        risk_cat = "Medium"
    elif risk_score <= 74:
        risk_cat = "High"
    else:
        risk_cat = "Critical"

    # 7. Protected Pay Decision Engine
    #    - ONLY for verified BILL_PAYMENT: immediate transfer (BILL_FAST_TRACK -> COMPLETED)
    #      regardless of whether the receiver is KNOWN or UNKNOWN, and without triggering
    #      the 1-hour gateway. (Demo PIN, bill verification, locked exact amount, registered
    #      recipient, hard limits, and balance checks are still strictly enforced; AI risk
    #      score and velocity warnings are still computed and logged.)
    #    - For all STANDARD (non-bill) payments: Critical fraud, velocity, and EXISTING
    #      Known vs Unknown Recipient Limits apply unchanged.
    exceeds_applicable_limit = amount > applicable_limit
    if bill_verified:
        gateway_mode = "BILL_FAST_TRACK"
        decision_reason = (
            f"Verified bill payment of ₹{float(amount):,.2f} to {recipient_classification} recipient — "
            "processed immediately (immediate transfer applies only to verified bill payments; "
            f"AI risk logged as {risk_cat} {risk_score:.1f}/100)."
        )
    elif risk_cat == "Critical":
        gateway_mode = "ONE_HOUR_GATEWAY"
        decision_reason = (
            f"Critical risk ({risk_score:.1f}/100): forced into 1-hour protected payment gateway "
            "(saved contacts cannot bypass critical fraud checks)."
        )
    elif velocity["is_suspicious"]:
        gateway_mode = "ONE_HOUR_GATEWAY"
        decision_reason = "Velocity/split-transaction pattern detected — routed to 1-hour protected payment gateway."
    elif exceeds_applicable_limit:
        gateway_mode = "ONE_HOUR_GATEWAY"
        decision_reason = (
            f"{recipient_classification} recipient payment of ₹{float(amount):,.2f} exceeds your "
            f"{limit_label} of ₹{float(applicable_limit):,.2f} — routed to 1-hour protected payment gateway."
        )
    else:
        gateway_mode = "IMMEDIATE"
        decision_reason = (
            f"{recipient_classification} recipient payment within your {limit_label} "
            f"(₹{float(applicable_limit):,.2f}) and safe risk checks — processed immediately."
        )

    # 8. Atomic conditional debit on sender's simulated balance
    debit_result = db.execute(
        text(
            "UPDATE mock_upi_accounts SET balance = balance - :amt "
            "WHERE id = :acc_id AND balance >= :amt"
        ),
        {"amt": str(amount), "acc_id": sender_acc.id},
    )
    if debit_result.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Insufficient simulated balance for this payment.",
        )

    is_immediate = gateway_mode in ("IMMEDIATE", "BILL_FAST_TRACK")
    final_status = "COMPLETED" if is_immediate else "PENDING_RELEASE"
    release_at = None if is_immediate else (now + timedelta(minutes=GATEWAY_DELAY_MINUTES))

    # Credit recipient immediately ONLY if fast-tracked
    if is_immediate:
        db.execute(
            text("UPDATE mock_upi_accounts SET balance = balance + :amt WHERE id = :acc_id"),
            {"amt": str(amount), "acc_id": recipient_acc.id},
        )

    # Record in Module 1 Transaction history for backward compatibility
    m1_txn = Transaction(
        user_id=sender.id,
        sender_upi_id=sender_acc.upi_id,
        recipient_id=saved_contact.id if saved_contact else None,
        recipient_upi_id=recipient_acc.upi_id,
        recipient_name=recipient_user.full_name,
        amount=amount,
        note=note,
        status="completed" if is_immediate else "pending_release",
        risk_score=Decimal(str(round(risk_score, 2))),
        risk_flags=json.dumps([a["code"] for a in explanations]),
        pin_verified=True,
    )
    db.add(m1_txn)
    db.flush()

    payment = GatewayPayment(
        idempotency_key=idempotency_key,
        sender_id=sender.id,
        sender_upi_id=sender_acc.upi_id,
        recipient_id=recipient_user.id,
        recipient_upi_id=recipient_acc.upi_id,
        recipient_verified_name=recipient_user.full_name,
        recipient_masked_phone=mask_phone(recipient_user.phone),
        amount=amount,
        note=note,
        is_saved_contact=is_saved,
        payment_type=payment_type,
        bill_document_id=bill_document_id,
        gateway_mode=gateway_mode,
        status=final_status,
        release_at=release_at,
        released_at=now if is_immediate else None,
        risk_score=Decimal(str(round(risk_score, 2))),
        risk_category=risk_cat,
        risk_explanations_json=json.dumps(explanations),
        velocity_flags_json=json.dumps(velocity["flags"]),
        decision_reason=decision_reason,
        demo_pin_verified=True,
        sender_txn_id=m1_txn.id,
    )
    db.add(payment)
    db.flush()

    _audit(
        db,
        payment.id,
        event_type="PAYMENT_CREATED",
        from_status=None,
        to_status=final_status,
        details=decision_reason,
        actor_id=sender.id,
        actor_role="sender",
    )

    # Notify sender & recipient
    if is_immediate:
        create_security_alert(
            db,
            sender.id,
            "GATEWAY_COMPLETED",
            "info",
            f"Payment Completed: ₹{float(amount):,.2f}",
            f"Sent ₹{float(amount):,.2f} to {recipient_user.full_name} ({gateway_mode}). Txn ID: {payment.id}",
        )
        create_security_alert(
            db,
            recipient_user.id,
            "PAYMENT_RECEIVED",
            "info",
            f"Payment Received: ₹{float(amount):,.2f}",
            f"Received ₹{float(amount):,.2f} from {sender.full_name}. Txn ID: {payment.id}",
        )
    else:
        create_security_alert(
            db,
            sender.id,
            "GATEWAY_PENDING_RELEASE",
            "medium" if risk_cat in ("Low", "Medium") else "high",
            f"1-Hour Protected Payment: ₹{float(amount):,.2f}",
            f"₹{float(amount):,.2f} to {recipient_user.full_name} is in PENDING_RELEASE for 60 minutes. You can Report Fraud before release. Txn ID: {payment.id}",
        )
        create_security_alert(
            db,
            recipient_user.id,
            "INCOMING_PENDING_RELEASE",
            "info",
            f"Incoming Protected Payment: ₹{float(amount):,.2f}",
            f"{sender.full_name} initiated ₹{float(amount):,.2f}. Funds will release after 60 minutes if no complaint is filed. Txn ID: {payment.id}",
        )

    db.commit()
    db.refresh(payment)
    serialized = serialize_payment(db, payment)

    event_hub.publish(
        "gateway.payment_updated",
        serialized,
        target_user_ids={sender.id, recipient_user.id},
    )
    return serialized


def release_due_payments(db: Session) -> List[Dict[str, Any]]:
    """Atomically release all PENDING_RELEASE payments whose release_at timestamp has passed."""
    now = datetime.now(timezone.utc)
    due = (
        db.query(GatewayPayment)
        .filter(
            GatewayPayment.status == "PENDING_RELEASE",
            GatewayPayment.release_at.isnot(None),
            GatewayPayment.release_at <= now,
        )
        .all()
    )
    released_list: List[Dict[str, Any]] = []

    for p in due:
        # Conditional atomic state transition prevents duplicate releases
        upd = db.execute(
            text(
                "UPDATE gateway_payments SET status = 'COMPLETED', released_at = :now "
                "WHERE id = :pid AND status = 'PENDING_RELEASE'"
            ),
            {"now": now.isoformat(), "pid": p.id},
        )
        if upd.rowcount != 1:
            continue

        recipient_acc = (
            db.query(MockUpiAccount)
            .filter(MockUpiAccount.user_id == p.recipient_id)
            .order_by(MockUpiAccount.is_primary.desc(), MockUpiAccount.created_at.asc())
            .first()
        )
        if recipient_acc:
            db.execute(
                text("UPDATE mock_upi_accounts SET balance = balance + :amt WHERE id = :acc_id"),
                {"amt": str(p.amount), "acc_id": recipient_acc.id},
            )
        if p.sender_txn_id:
            db.execute(
                text("UPDATE transactions SET status = 'completed' WHERE id = :tid"),
                {"tid": p.sender_txn_id},
            )

        _audit(
            db,
            p.id,
            event_type="AUTO_RELEASED",
            from_status="PENDING_RELEASE",
            to_status="COMPLETED",
            details="60-minute protected window elapsed with no pending complaint; funds released.",
        )
        create_security_alert(
            db,
            p.sender_id,
            "GATEWAY_RELEASED",
            "info",
            f"Protected Payment Released: ₹{float(p.amount):,.2f}",
            f"Funds for {p.recipient_verified_name} (Txn {p.id}) have been released.",
        )
        create_security_alert(
            db,
            p.recipient_id,
            "PAYMENT_RECEIVED",
            "info",
            f"Funds Released: ₹{float(p.amount):,.2f}",
            f"₹{float(p.amount):,.2f} from protected payment {p.id} is now in your available balance.",
        )
        db.commit()
        db.refresh(p)
        serialized = serialize_payment(db, p)
        released_list.append(serialized)
        event_hub.publish(
            "gateway.payment_released",
            serialized,
            target_user_ids={p.sender_id, p.recipient_id},
        )

    return released_list


def file_fraud_complaint(
    db: Session,
    complainant: User,
    payment_id: str,
    category: str,
    description: str,
    evidence_note: Optional[str] = None,
) -> Dict[str, Any]:
    """Authenticate complainant, atomically freeze pending release, create complaint & reversal,
    and credit the sender's simulated available balance inside a single DB transaction.

    Protects against:
    - Duplicate complaint/refund submissions (idempotent return of existing reversal)
    - Concurrent release vs reversal race conditions (conditional SQL WHERE status='PENDING_RELEASE')
    - Partial failures (full rollback on any exception)
    """
    p = db.query(GatewayPayment).filter(GatewayPayment.id == payment_id).first()
    if not p:
        raise HTTPException(status_code=404, detail="Gateway payment not found.")
    if p.sender_id != complainant.id:
        raise HTTPException(
            status_code=403,
            detail="Only the sender can file a fraud complaint for this payment.",
        )

    # Idempotency: if already reversed via a valid complaint by this sender, return without double-crediting
    existing_rev = (
        db.query(GatewayReversal)
        .filter(GatewayReversal.gateway_payment_id == p.id)
        .first()
    )
    if existing_rev and p.status == "REVERSED":
        return serialize_payment(db, p)

    if p.status != "PENDING_RELEASE":
        raise HTTPException(
            status_code=409,
            detail=(
                f"Cannot automatically reverse because payment status is '{p.status}'. "
                "Completed payments require an authorised dispute review."
            ),
        )

    existing_c = (
        db.query(GatewayComplaint)
        .filter(GatewayComplaint.gateway_payment_id == p.id)
        .first()
    )
    if existing_c:
        raise HTTPException(
            status_code=409,
            detail="A complaint has already been filed for this transaction.",
        )

    now = datetime.now(timezone.utc)
    amt_str = str(p.amount)
    amt_float = float(p.amount)

    try:
        # 1. Conditional atomic freeze — prevents race with auto-release
        upd = db.execute(
            text(
                "UPDATE gateway_payments SET status = 'COMPLAINT_PENDING', updated_at = :now "
                "WHERE id = :pid AND status = 'PENDING_RELEASE'"
            ),
            {"pid": p.id, "now": now.isoformat()},
        )
        if upd.rowcount != 1:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Payment could not be frozen due to a concurrent status change.",
            )

        # 2. Create complaint record
        complaint = GatewayComplaint(
            gateway_payment_id=p.id,
            complainant_id=complainant.id,
            category=category.strip()[:80],
            description=description.strip()[:1000],
            evidence_note=evidence_note.strip()[:500] if evidence_note else None,
            status="VERIFIED_REVERSED",
            resolution_note="Auto-reversed simulated pending gateway payment upon valid sender complaint.",
            resolved_at=now,
        )
        db.add(complaint)
        db.flush()

        # 3. Record immutable reversal ledger entry (unique on gateway_payment_id)
        reversal = GatewayReversal(
            gateway_payment_id=p.id,
            complaint_id=complaint.id,
            sender_id=p.sender_id,
            amount=p.amount,
            reason=f"Fraud complaint ({category.strip()[:80]}): {description.strip()[:200]}",
        )
        db.add(reversal)
        db.flush()

        # 4. Atomically credit sender's primary simulated available balance
        sender_acc = (
            db.query(MockUpiAccount)
            .filter(MockUpiAccount.user_id == p.sender_id)
            .order_by(MockUpiAccount.is_primary.desc(), MockUpiAccount.created_at.asc())
            .first()
        )
        if not sender_acc:
            raise RuntimeError("Sender simulated UPI account not found for reversal.")

        credit_upd = db.execute(
            text("UPDATE mock_upi_accounts SET balance = balance + :amt WHERE id = :acc_id"),
            {"amt": amt_str, "acc_id": sender_acc.id},
        )
        if credit_upd.rowcount != 1:
            raise RuntimeError("Failed to credit sender simulated balance.")

        # 5. Transition gateway payment & linked Module 1 transaction to REVERSED and clear release_at
        db.execute(
            text(
                "UPDATE gateway_payments SET status = 'REVERSED', release_at = NULL, updated_at = :now "
                "WHERE id = :pid AND status = 'COMPLAINT_PENDING'"
            ),
            {"pid": p.id, "now": now.isoformat()},
        )
        if p.sender_txn_id:
            db.execute(
                text("UPDATE transactions SET status = 'reversed' WHERE id = :tid"),
                {"tid": p.sender_txn_id},
            )

        # 6. Audit logs
        _audit(
            db,
            p.id,
            event_type="COMPLAINT_FROZEN",
            from_status="PENDING_RELEASE",
            to_status="COMPLAINT_PENDING",
            details=f"Fraud complaint filed ({category}). Scheduled release stopped.",
            actor_id=complainant.id,
            actor_role="sender",
        )
        _audit(
            db,
            p.id,
            event_type="COMPLAINT_REVERSED",
            from_status="COMPLAINT_PENDING",
            to_status="REVERSED",
            details=(
                f"Simulated reversal {reversal.id} completed; ₹{amt_float:,.2f} credited back to sender."
            ),
            actor_id=complainant.id,
            actor_role="system",
        )

        # 7. Notify sender & recipient
        create_security_alert(
            db,
            p.sender_id,
            "PAYMENT_REVERSED",
            "info",
            f"Refund Completed: ₹{amt_float:,.2f}",
            (
                f"Complaint {complaint.id} froze and reversed Txn {p.id}. "
                f"₹{amt_float:,.2f} has been credited back to your available balance. "
                f"Reversal Ref: {reversal.id}"
            ),
        )
        create_security_alert(
            db,
            p.recipient_id,
            "PAYMENT_REVERSED",
            "high",
            f"Pending Payment Reversed: ₹{amt_float:,.2f}",
            f"Txn {p.id} was frozen and reversed due to a sender fraud complaint (Complaint ID: {complaint.id}).",
        )

        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Reversal failed and was rolled back cleanly: {exc}",
        )

    db.refresh(p)
    serialized = serialize_payment(db, p)
    event_hub.publish(
        "gateway.complaint_resolved",
        serialized,
        target_user_ids={p.sender_id, p.recipient_id},
    )
    return serialized


def resolve_complaint_admin(
    db: Session,
    admin: User,
    complaint_id: str,
    decision: str,  # VERIFY_AND_REVERSE or REJECT_AND_RESUME
    resolution_note: str,
) -> Dict[str, Any]:
    """Authorised admin decision to either reverse a verified complaint or resume release."""
    complaint = db.query(GatewayComplaint).filter(GatewayComplaint.id == complaint_id).first()
    if not complaint:
        raise HTTPException(status_code=404, detail="Complaint not found.")
    if complaint.status != "COMPLAINT_PENDING":
        raise HTTPException(status_code=409, detail=f"Complaint already resolved as '{complaint.status}'.")

    p = db.query(GatewayPayment).filter(GatewayPayment.id == complaint.gateway_payment_id).first()
    if not p or p.status != "COMPLAINT_PENDING":
        raise HTTPException(status_code=409, detail="Associated payment is not in COMPLAINT_PENDING state.")

    now = datetime.now(timezone.utc)

    if decision == "VERIFY_AND_REVERSE":
        # Guard against duplicate refunds
        if db.query(GatewayReversal).filter(GatewayReversal.gateway_payment_id == p.id).first():
            raise HTTPException(status_code=409, detail="Payment has already been reversed.")

        sender_acc = (
            db.query(MockUpiAccount)
            .filter(MockUpiAccount.user_id == p.sender_id)
            .order_by(MockUpiAccount.is_primary.desc(), MockUpiAccount.created_at.asc())
            .first()
        )
        if sender_acc:
            db.execute(
                text("UPDATE mock_upi_accounts SET balance = balance + :amt WHERE id = :acc_id"),
                {"amt": str(p.amount), "acc_id": sender_acc.id},
            )
        p.status = "REVERSED"
        complaint.status = "VERIFIED_REVERSED"
        complaint.resolution_note = resolution_note[:500]
        complaint.resolved_by_admin_id = admin.id
        complaint.resolved_at = now

        db.add(
            GatewayReversal(
                gateway_payment_id=p.id,
                complaint_id=complaint.id,
                sender_id=p.sender_id,
                amount=p.amount,
                reason=resolution_note[:500],
                authorized_by_admin_id=admin.id,
            )
        )
        if p.sender_txn_id:
            db.execute(
                text("UPDATE transactions SET status = 'reversed' WHERE id = :tid"),
                {"tid": p.sender_txn_id},
            )
        _audit(
            db,
            p.id,
            event_type="ADMIN_REVERSED",
            from_status="COMPLAINT_PENDING",
            to_status="REVERSED",
            details=f"Complaint verified by admin; simulated payment reversed to sender. Note: {resolution_note}",
            actor_id=admin.id,
            actor_role="admin",
        )
        create_security_alert(
            db,
            p.sender_id,
            "PAYMENT_REVERSED",
            "info",
            f"Simulated Refund Complete: ₹{float(p.amount):,.2f}",
            f"Your verified complaint on Txn {p.id} resulted in a simulated reversal to your balance.",
        )
        create_security_alert(
            db,
            p.recipient_id,
            "PAYMENT_REVERSED",
            "high",
            f"Pending Payment Reversed: ₹{float(p.amount):,.2f}",
            f"Txn {p.id} was reversed following a verified fraud complaint.",
        )
    elif decision == "REJECT_AND_RESUME":
        complaint.status = "REJECTED_RESUMED"
        complaint.resolution_note = resolution_note[:500]
        complaint.resolved_by_admin_id = admin.id
        complaint.resolved_at = now
        p.status = "PENDING_RELEASE"
        if p.release_at is None or _ensure_utc(p.release_at) <= now:
            p.release_at = now + timedelta(minutes=5)
        if p.sender_txn_id:
            db.execute(
                text("UPDATE transactions SET status = 'pending_release' WHERE id = :tid"),
                {"tid": p.sender_txn_id},
            )
        _audit(
            db,
            p.id,
            event_type="ADMIN_RESUMED",
            from_status="COMPLAINT_PENDING",
            to_status="PENDING_RELEASE",
            details=f"Complaint rejected by admin; release resumed. Note: {resolution_note}",
            actor_id=admin.id,
            actor_role="admin",
        )
        create_security_alert(
            db,
            p.sender_id,
            "COMPLAINT_REJECTED",
            "info",
            f"Complaint Rejected: Txn {p.id[:8]}...",
            f"Investigation closed; scheduled release resumed. Note: {resolution_note}",
        )
        create_security_alert(
            db,
            p.recipient_id,
            "PAYMENT_RELEASE_RESUMED",
            "info",
            f"Release Resumed: ₹{float(p.amount):,.2f}",
            f"Txn {p.id} complaint was rejected; scheduled release has resumed.",
        )
    else:
        raise HTTPException(status_code=400, detail="decision must be VERIFY_AND_REVERSE or REJECT_AND_RESUME.")

    db.commit()
    db.refresh(p)
    serialized = serialize_payment(db, p)
    event_hub.publish(
        "gateway.complaint_resolved",
        serialized,
        target_user_ids={p.sender_id, p.recipient_id},
    )
    return serialized
