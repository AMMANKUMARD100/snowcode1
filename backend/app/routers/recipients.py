"""Saved recipients and trusted contact management routes."""

from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_client_ip, get_current_user, log_security_event
from app.models import Recipient, User
from app.schemas import RecipientCreateRequest, RecipientResponse, RecipientUpdateRequest

router = APIRouter(prefix="/api/v1/recipients", tags=["Recipients"])


@router.get("", response_model=List[RecipientResponse])
def list_recipients(
    trusted_only: bool = False,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List saved recipients, optionally filtered to trusted contacts."""
    query = db.query(Recipient).filter(Recipient.user_id == user.id)
    if trusted_only:
        query = query.filter(Recipient.is_trusted.is_(True))
    return query.order_by(Recipient.is_trusted.desc(), Recipient.name.asc()).all()


@router.post("", response_model=RecipientResponse, status_code=status.HTTP_201_CREATED)
def add_recipient(
    payload: RecipientCreateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Add a new saved recipient."""
    existing = (
        db.query(Recipient)
        .filter(Recipient.user_id == user.id, Recipient.upi_id == payload.upi_id)
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A recipient with this UPI ID is already saved.",
        )

    recipient = Recipient(
        user_id=user.id,
        name=payload.name.strip(),
        upi_id=payload.upi_id,
        nickname=payload.nickname.strip() if payload.nickname else None,
        is_trusted=payload.is_trusted,
        trust_marked_at=datetime.now(timezone.utc) if payload.is_trusted else None,
        custom_limit=payload.custom_limit,
        notes=payload.notes.strip() if payload.notes else None,
    )
    db.add(recipient)
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="RECIPIENT_ADDED",
        description=f"Added recipient {recipient.name} ({recipient.upi_id}).",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(recipient)
    return recipient


@router.put("/{recipient_id}", response_model=RecipientResponse)
def update_recipient(
    recipient_id: str,
    payload: RecipientUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Edit a saved recipient."""
    recipient = (
        db.query(Recipient)
        .filter(Recipient.id == recipient_id, Recipient.user_id == user.id)
        .first()
    )
    if not recipient:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")

    if payload.upi_id is not None and payload.upi_id != recipient.upi_id:
        dup = (
            db.query(Recipient)
            .filter(
                Recipient.user_id == user.id,
                Recipient.upi_id == payload.upi_id,
                Recipient.id != recipient_id,
            )
            .first()
        )
        if dup:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Another recipient already uses this UPI ID.",
            )
        recipient.upi_id = payload.upi_id

    if payload.name is not None:
        recipient.name = payload.name.strip()
    if payload.nickname is not None:
        recipient.nickname = payload.nickname.strip() or None
    if payload.notes is not None:
        recipient.notes = payload.notes.strip() or None
    if payload.is_trusted is not None:
        recipient.is_trusted = payload.is_trusted
        recipient.trust_marked_at = datetime.now(timezone.utc) if payload.is_trusted else None
    if "custom_limit" in payload.model_fields_set:
        recipient.custom_limit = payload.custom_limit

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="RECIPIENT_UPDATED",
        description=f"Updated recipient {recipient.name} ({recipient.upi_id}).",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(recipient)
    return recipient


@router.patch("/{recipient_id}/trust", response_model=RecipientResponse)
def toggle_trusted_recipient(
    recipient_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Toggle trusted status for a saved recipient."""
    recipient = (
        db.query(Recipient)
        .filter(Recipient.id == recipient_id, Recipient.user_id == user.id)
        .first()
    )
    if not recipient:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")

    recipient.is_trusted = not recipient.is_trusted
    recipient.trust_marked_at = datetime.now(timezone.utc) if recipient.is_trusted else None
    action = "marked as trusted" if recipient.is_trusted else "removed from trusted"

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="RECIPIENT_TRUST_CHANGED",
        description=f"Recipient {recipient.name} ({recipient.upi_id}) {action}.",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    db.refresh(recipient)
    return recipient


@router.delete("/{recipient_id}", status_code=status.HTTP_200_OK)
def delete_recipient(
    recipient_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Remove a saved recipient."""
    recipient = (
        db.query(Recipient)
        .filter(Recipient.id == recipient_id, Recipient.user_id == user.id)
        .first()
    )
    if not recipient:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")

    name, upi_id = recipient.name, recipient.upi_id
    db.delete(recipient)
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="RECIPIENT_REMOVED",
        description=f"Removed recipient {name} ({upi_id}).",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    return {"message": "Recipient removed successfully."}
