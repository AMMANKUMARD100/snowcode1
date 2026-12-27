"""Simulated transaction authorization and transaction history routes."""

from datetime import datetime, timezone
from decimal import Decimal
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_client_ip, get_current_user, log_security_event
from app.models import (
    MockUpiAccount,
    Recipient,
    Transaction,
    TransactionLimitConfig,
    User,
)
from app.schemas import SimulatedTransactionCreateRequest, TransactionResponse
from app.security import verify_secret

router = APIRouter(prefix="/api/v1/transactions", tags=["Transactions"])


def _is_daytime(hour: int, start_hour: int, end_hour: int) -> bool:
    if start_hour <= end_hour:
        return start_hour <= hour < end_hour
    return hour >= start_hour or hour < end_hour


@router.get("", response_model=List[TransactionResponse])
def list_transactions(
    status_filter: Optional[str] = None,
    limit: int = 50,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List user's simulated transaction history."""
    safe_limit = min(max(limit, 1), 100)
    query = db.query(Transaction).filter(Transaction.user_id == user.id)
    if status_filter:
        query = query.filter(Transaction.status == status_filter)
    return query.order_by(Transaction.created_at.desc()).limit(safe_limit).all()


@router.post("/simulate", response_model=TransactionResponse, status_code=status.HTTP_201_CREATED)
def simulate_transaction(
    payload: SimulatedTransactionCreateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Simulate a UPI payment after verifying Demo Authorization PIN and user limits."""
    if not user.demo_pin_hash:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please configure a Demo Authorization PIN in Security Settings first.",
        )

    if not verify_secret(payload.demo_pin, user.demo_pin_hash):
        log_security_event(
            db=db,
            user_id=user.id,
            event_type="TXN_PIN_FAILED",
            description=f"Simulated transaction to {payload.recipient_upi_id} failed Demo PIN check.",
            ip_address=get_client_ip(request),
            status_label="warning",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Demo Authorization PIN.",
        )

    # Select sender mock UPI account
    sender_query = db.query(MockUpiAccount).filter(MockUpiAccount.user_id == user.id)
    if payload.sender_upi_id:
        sender_account = sender_query.filter(
            MockUpiAccount.upi_id == payload.sender_upi_id.strip().lower()
        ).first()
    else:
        sender_account = sender_query.order_by(MockUpiAccount.is_primary.desc()).first()

    if not sender_account:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No mock UPI account found. Please create one first.",
        )

    recipient = (
        db.query(Recipient)
        .filter(Recipient.user_id == user.id, Recipient.upi_id == payload.recipient_upi_id)
        .first()
    )

    # Enforce user-configured limits (including separate known/saved vs unknown contact limits)
    limits = (
        db.query(TransactionLimitConfig).filter(TransactionLimitConfig.user_id == user.id).first()
    )
    if limits:
        if recipient is not None:
            contact_limit = recipient.custom_limit if recipient.custom_limit is not None else limits.known_contact_limit
            contact_label = f"saved contact ({recipient.name})" if recipient.custom_limit is not None else "known/saved contact"
            if payload.amount > contact_limit:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Amount exceeds your {contact_label} limit of ₹{contact_limit}.",
                )
        else:
            if payload.amount > limits.unknown_contact_limit:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Amount exceeds your unknown/unsaved recipient limit of ₹{limits.unknown_contact_limit}.",
                )

        if payload.amount > limits.max_single_transaction:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Amount exceeds your maximum single transaction limit of ₹{limits.max_single_transaction}.",
            )
        current_hour = datetime.now(timezone.utc).hour
        is_day = _is_daytime(current_hour, limits.daytime_start_hour, limits.daytime_end_hour)
        active_window_limit = limits.daytime_limit if is_day else limits.nighttime_limit
        window_name = "daytime" if is_day else "night-time"
        if payload.amount > active_window_limit:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Amount exceeds your {window_name} transaction limit of ₹{active_window_limit}.",
            )

    if Decimal(sender_account.balance) < payload.amount:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Insufficient mock UPI balance for this simulated transaction.",
        )

    recipient_name = (
        recipient.name
        if recipient
        else (payload.recipient_name.strip() if payload.recipient_name else payload.recipient_upi_id.split("@")[0])
    )

    sender_account.balance = Decimal(sender_account.balance) - payload.amount

    txn = Transaction(
        user_id=user.id,
        sender_upi_id=sender_account.upi_id,
        recipient_id=recipient.id if recipient else None,
        recipient_upi_id=payload.recipient_upi_id,
        recipient_name=recipient_name,
        amount=payload.amount,
        note=payload.note.strip() if payload.note else None,
        status="completed",
        pin_verified=True,
    )
    db.add(txn)

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="TXN_SIMULATED",
        description=f"Simulated payment of ₹{payload.amount} to {payload.recipient_upi_id}.",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(txn)
    return txn
