"""Security settings: Demo Authorization PIN, transaction limits, trusted devices, and audit logs."""

from datetime import datetime, timezone
import secrets
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_client_ip, get_current_user, log_security_event
from app.models import (
    SecurityActivityLog,
    TransactionLimitConfig,
    TrustedDevice,
    User,
)
from app.schemas import (
    DemoPinSetRequest,
    DemoPinStatusResponse,
    DemoPinVerifyRequest,
    DemoPinVerifyResponse,
    SecurityActivityLogResponse,
    TransactionLimitResponse,
    TransactionLimitUpdateRequest,
    TrustedDeviceCreateRequest,
    TrustedDeviceResponse,
)
from app.security import hash_secret, verify_secret

router = APIRouter(prefix="/api/v1/security", tags=["Security Settings"])


# ---------------------------------------------------------------------------
# Demo Authorization PIN (Strictly separate from real banking UPI PIN)
# ---------------------------------------------------------------------------

@router.get("/demo-pin/status", response_model=DemoPinStatusResponse)
def get_demo_pin_status(user: User = Depends(get_current_user)):
    """Check whether the user has configured a Demo Authorization PIN."""
    return DemoPinStatusResponse(
        has_demo_pin=bool(user.demo_pin_hash),
        demo_pin_updated_at=user.demo_pin_updated_at,
    )


@router.post("/demo-pin", response_model=DemoPinStatusResponse)
def set_or_update_demo_pin(
    payload: DemoPinSetRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Configure or update the Demo Authorization PIN (never a real UPI PIN)."""
    if user.demo_pin_hash and payload.current_password:
        if not verify_secret(payload.current_password, user.password_hash):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current account password is incorrect.",
            )

    user.demo_pin_hash = hash_secret(payload.pin)
    user.demo_pin_updated_at = datetime.now(timezone.utc)

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="DEMO_PIN_UPDATED",
        description="Demo Authorization PIN was configured/updated (PIN value never logged).",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(user)
    return DemoPinStatusResponse(
        has_demo_pin=True,
        demo_pin_updated_at=user.demo_pin_updated_at,
    )


@router.post("/demo-pin/verify", response_model=DemoPinVerifyResponse)
def verify_demo_pin(
    payload: DemoPinVerifyRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Verify the Demo Authorization PIN without exposing any PIN value."""
    if not user.demo_pin_hash:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Demo Authorization PIN is not configured yet.",
        )

    is_valid = verify_secret(payload.pin, user.demo_pin_hash)
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="DEMO_PIN_VERIFIED" if is_valid else "DEMO_PIN_FAILED",
        description=(
            "Demo Authorization PIN verified."
            if is_valid
            else "Failed Demo Authorization PIN verification attempt."
        ),
        ip_address=get_client_ip(request),
        status_label="success" if is_valid else "warning",
    )
    db.commit()

    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Demo Authorization PIN.",
        )

    return DemoPinVerifyResponse(verified=True, message="Demo Authorization PIN verified.")


# ---------------------------------------------------------------------------
# Transaction Limits
# ---------------------------------------------------------------------------

@router.get("/limits", response_model=TransactionLimitResponse)
def get_transaction_limits(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Get user-configurable daytime, night-time, and single transaction limits."""
    config = (
        db.query(TransactionLimitConfig).filter(TransactionLimitConfig.user_id == user.id).first()
    )
    if not config:
        config = TransactionLimitConfig(user_id=user.id)
        db.add(config)
        db.commit()
        db.refresh(config)
    return config


@router.put("/limits", response_model=TransactionLimitResponse)
def update_transaction_limits(
    payload: TransactionLimitUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update daytime, night-time, and maximum single transaction limits."""
    config = (
        db.query(TransactionLimitConfig).filter(TransactionLimitConfig.user_id == user.id).first()
    )
    if not config:
        config = TransactionLimitConfig(user_id=user.id)
        db.add(config)

    config.daytime_limit = payload.daytime_limit
    config.nighttime_limit = payload.nighttime_limit
    if payload.daily_limit is not None:
        config.daily_limit = payload.daily_limit
    config.max_single_transaction = payload.max_single_transaction
    if payload.known_contact_limit is not None:
        config.known_contact_limit = payload.known_contact_limit
    if payload.unknown_contact_limit is not None:
        config.unknown_contact_limit = payload.unknown_contact_limit
    config.daytime_start_hour = payload.daytime_start_hour
    config.daytime_end_hour = payload.daytime_end_hour

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="LIMITS_UPDATED",
        description=(
            f"Updated limits: Day={payload.daytime_limit}, Night={payload.nighttime_limit}, "
            f"MaxSingle={payload.max_single_transaction}, "
            f"KnownContact={config.known_contact_limit}, UnknownContact={config.unknown_contact_limit}."
        ),
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(config)
    return config


# ---------------------------------------------------------------------------
# Trusted Devices
# ---------------------------------------------------------------------------

@router.get("/devices", response_model=List[TrustedDeviceResponse])
def list_trusted_devices(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List all registered devices for the user."""
    return (
        db.query(TrustedDevice)
        .filter(TrustedDevice.user_id == user.id)
        .order_by(TrustedDevice.last_seen_at.desc())
        .all()
    )


@router.post("/devices", response_model=TrustedDeviceResponse, status_code=status.HTTP_201_CREATED)
def register_trusted_device(
    payload: TrustedDeviceCreateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Register a new device."""
    fingerprint = payload.device_fingerprint or secrets.token_hex(16)
    device = TrustedDevice(
        user_id=user.id,
        device_name=payload.device_name.strip(),
        device_fingerprint=fingerprint,
        device_type=payload.device_type,
        os_info=payload.os_info,
        browser_info=payload.browser_info,
        ip_address=get_client_ip(request),
        is_trusted=payload.is_trusted,
    )
    db.add(device)
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="DEVICE_REGISTERED",
        description=f"Registered device '{device.device_name}'.",
        ip_address=get_client_ip(request),
        device_info=device.device_name,
        status_label="success",
    )
    db.commit()
    db.refresh(device)
    return device


@router.patch("/devices/{device_id}/trust", response_model=TrustedDeviceResponse)
def toggle_device_trust(
    device_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Toggle trusted status of a registered device."""
    device = (
        db.query(TrustedDevice)
        .filter(TrustedDevice.id == device_id, TrustedDevice.user_id == user.id)
        .first()
    )
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")

    device.is_trusted = not device.is_trusted
    state = "trusted" if device.is_trusted else "untrusted"
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="DEVICE_TRUST_CHANGED",
        description=f"Device '{device.device_name}' marked as {state}.",
        ip_address=get_client_ip(request),
        device_info=device.device_name,
        status_label="success",
    )
    db.commit()
    db.refresh(device)
    return device


@router.delete("/devices/{device_id}", status_code=status.HTTP_200_OK)
def remove_device(
    device_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Remove a registered device."""
    device = (
        db.query(TrustedDevice)
        .filter(TrustedDevice.id == device_id, TrustedDevice.user_id == user.id)
        .first()
    )
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")

    name = device.device_name
    db.delete(device)
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="DEVICE_REMOVED",
        description=f"Removed device '{name}'.",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    return {"message": "Device removed successfully."}


# ---------------------------------------------------------------------------
# Security Activity Logs
# ---------------------------------------------------------------------------

@router.get("/activity", response_model=List[SecurityActivityLogResponse])
def get_security_activity(
    limit: int = 30,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve recent security activity and audit logs."""
    safe_limit = min(max(limit, 1), 100)
    return (
        db.query(SecurityActivityLog)
        .filter(SecurityActivityLog.user_id == user.id)
        .order_by(SecurityActivityLog.created_at.desc())
        .limit(safe_limit)
        .all()
    )
