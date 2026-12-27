"""User profile, dashboard summary, and mock UPI account routes."""

from decimal import Decimal
import random
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import (
    get_client_ip,
    get_current_user,
    log_security_event,
    user_to_profile_response,
)
from app.models import (
    MockUpiAccount,
    Recipient,
    SecurityActivityLog,
    Transaction,
    TransactionLimitConfig,
    TrustedDevice,
    User,
)
from app.schemas import (
    DashboardSummaryResponse,
    MockUpiAccountCreateRequest,
    MockUpiAccountResponse,
    UserProfileResponse,
    UserProfileUpdateRequest,
)

router = APIRouter(prefix="/api/v1/profile", tags=["Profile & Mock UPI"])


@router.get("/me", response_model=UserProfileResponse)
def get_my_profile(user: User = Depends(get_current_user)):
    """Return the authenticated user's profile."""
    return user_to_profile_response(user)


@router.put("/me", response_model=UserProfileResponse)
def update_my_profile(
    payload: UserProfileUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update full name or phone number."""
    if payload.full_name is not None:
        user.full_name = payload.full_name.strip()

    if payload.phone is not None and payload.phone != user.phone:
        existing = db.query(User).filter(User.phone == payload.phone, User.id != user.id).first()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Phone number is already in use.",
            )
        user.phone = payload.phone

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="PROFILE_UPDATED",
        description="User profile information was updated.",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(user)
    return user_to_profile_response(user)


@router.get("/dashboard", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregated dashboard data for Module 1."""
    upi_accounts = (
        db.query(MockUpiAccount)
        .filter(MockUpiAccount.user_id == user.id)
        .order_by(MockUpiAccount.is_primary.desc(), MockUpiAccount.created_at.asc())
        .all()
    )
    primary_upi = upi_accounts[0] if upi_accounts else None
    total_balance = sum((acc.balance for acc in upi_accounts), Decimal("0.00"))

    recipients_count = db.query(Recipient).filter(Recipient.user_id == user.id).count()
    trusted_recipients_count = (
        db.query(Recipient)
        .filter(Recipient.user_id == user.id, Recipient.is_trusted.is_(True))
        .count()
    )
    trusted_devices_count = (
        db.query(TrustedDevice)
        .filter(TrustedDevice.user_id == user.id, TrustedDevice.is_trusted.is_(True))
        .count()
    )

    limit_config = (
        db.query(TransactionLimitConfig).filter(TransactionLimitConfig.user_id == user.id).first()
    )
    if not limit_config:
        limit_config = TransactionLimitConfig(user_id=user.id)
        db.add(limit_config)
        db.commit()
        db.refresh(limit_config)

    recent_transactions = (
        db.query(Transaction)
        .filter(Transaction.user_id == user.id)
        .order_by(Transaction.created_at.desc())
        .limit(5)
        .all()
    )
    recent_activity = (
        db.query(SecurityActivityLog)
        .filter(SecurityActivityLog.user_id == user.id)
        .order_by(SecurityActivityLog.created_at.desc())
        .limit(6)
        .all()
    )

    return DashboardSummaryResponse(
        user=user_to_profile_response(user),
        primary_upi=primary_upi,
        upi_accounts_count=len(upi_accounts),
        total_balance=total_balance,
        recipients_count=recipients_count,
        trusted_recipients_count=trusted_recipients_count,
        trusted_devices_count=trusted_devices_count,
        recent_transactions=recent_transactions,
        limit_config=limit_config,
        recent_activity=recent_activity,
    )


@router.get("/upi-accounts", response_model=List[MockUpiAccountResponse])
def list_mock_upi_accounts(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List all mock UPI accounts belonging to the user."""
    return (
        db.query(MockUpiAccount)
        .filter(MockUpiAccount.user_id == user.id)
        .order_by(MockUpiAccount.is_primary.desc(), MockUpiAccount.created_at.asc())
        .all()
    )


@router.post(
    "/upi-accounts",
    response_model=MockUpiAccountResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_mock_upi_account(
    payload: MockUpiAccountCreateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create a new mock UPI account for demonstration."""
    if db.query(MockUpiAccount).filter(MockUpiAccount.upi_id == payload.upi_id).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This mock UPI ID is already registered.",
        )

    if payload.is_primary:
        db.query(MockUpiAccount).filter(MockUpiAccount.user_id == user.id).update(
            {"is_primary": False}
        )

    masked = f"XXXX{random.randint(1000, 9999)}"
    account = MockUpiAccount(
        user_id=user.id,
        upi_id=payload.upi_id,
        bank_name=payload.bank_name.strip(),
        account_number_masked=masked,
        balance=payload.initial_balance,
        is_primary=payload.is_primary,
    )
    db.add(account)

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="MOCK_UPI_CREATED",
        description=f"Created mock UPI account {payload.upi_id}.",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(account)
    return account


@router.patch("/upi-accounts/{account_id}/primary", response_model=MockUpiAccountResponse)
def set_primary_mock_upi(
    account_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Set a mock UPI account as the user's primary account."""
    account = (
        db.query(MockUpiAccount)
        .filter(MockUpiAccount.id == account_id, MockUpiAccount.user_id == user.id)
        .first()
    )
    if not account:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Mock UPI account not found.")

    db.query(MockUpiAccount).filter(MockUpiAccount.user_id == user.id).update(
        {"is_primary": False}
    )
    account.is_primary = True
    db.commit()
    db.refresh(account)
    return account
