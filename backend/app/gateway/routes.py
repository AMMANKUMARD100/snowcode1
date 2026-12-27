"""FastAPI routes for KavachUPI Registered Recipient Lookup, 1-Hour Protected Gateway, AI Bill Payment, Admin Investigation, and SSE."""

import asyncio
from decimal import Decimal
import json
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
import jwt
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_current_user, require_admin
from app.gateway.bill_verifier import verify_and_store_bill
from app.gateway.events import event_hub
from app.gateway.service import (
    file_fraud_complaint,
    find_registered_user_by_phone,
    get_active_limit_status,
    get_saved_contacts_with_verification,
    initiate_gateway_payment,
    lookup_recipient,
    release_due_payments,
    resolve_complaint_admin,
    serialize_payment,
)
from app.models import (
    BillDocument,
    GatewayComplaint,
    GatewayPayment,
    GatewayReversal,
    User,
    UserSession,
)
from app.security import decode_access_token, hash_token_jti

router = APIRouter(prefix="/api/v1", tags=["Protected Payment Gateway & Real-Time SSE"])


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------

class GatewayInitiateRequest(BaseModel):
    recipient_phone: str = Field(..., min_length=10, max_length=16)
    amount: Decimal = Field(..., gt=0, le=Decimal("500000.00"))
    demo_pin: str = Field(..., min_length=4, max_length=6)
    idempotency_key: str = Field(..., min_length=6, max_length=120)
    note: Optional[str] = Field(default=None, max_length=255)
    payment_type: str = Field(default="STANDARD")  # STANDARD or BILL_PAYMENT
    bill_document_id: Optional[str] = None


class ComplaintCreateRequest(BaseModel):
    category: str = Field(..., min_length=2, max_length=80)
    description: str = Field(..., min_length=5, max_length=1000)
    evidence_note: Optional[str] = Field(default=None, max_length=500)


class AdminResolveComplaintRequest(BaseModel):
    decision: str = Field(..., description="VERIFY_AND_REVERSE or REJECT_AND_RESUME")
    resolution_note: str = Field(..., min_length=3, max_length=500)


def _serialize_bill(doc: BillDocument) -> dict:
    return {
        "id": doc.id,
        "filename": doc.filename,
        "content_type": doc.content_type,
        "source_type": doc.source_type,
        "is_handwritten": doc.is_handwritten,
        "file_size_bytes": doc.file_size_bytes,
        "business_name": doc.business_name,
        "customer_name": getattr(doc, "customer_name", None),
        "gstin": doc.gstin,
        "business_address": doc.business_address,
        "invoice_number": doc.invoice_number,
        "invoice_date": doc.invoice_date,
        "total_amount": float(doc.total_amount) if doc.total_amount is not None else None,
        "tax_details": doc.tax_details,
        "verification_status": doc.verification_status,
        "gstin_syntax_valid": doc.gstin_syntax_valid,
        "gstin_checksum_valid": doc.gstin_checksum_valid,
        "gstin_authority_verified": doc.gstin_authority_verified,
        "is_duplicate": doc.is_duplicate,
        "recipient_name_matched": doc.recipient_name_matched,
        "manipulation_suspected": doc.manipulation_suspected,
        "checks": json.loads(doc.checks_json or "[]"),
        "notes": doc.notes,
        "created_at": doc.created_at.isoformat(),
    }


# ---------------------------------------------------------------------------
# Recipient Lookup & Protected Gateway Payments
# ---------------------------------------------------------------------------

@router.get("/gateway/limit-status")
def gateway_limit_status(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return server local time window (daytime/night-time) and active Protected Pay limits."""
    return get_active_limit_status(db, user)


@router.get("/gateway/saved-contacts")
def gateway_saved_contacts(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return saved contacts enriched with registered KavachUPI verified name & masked phone."""
    return get_saved_contacts_with_verification(db, user)


@router.get("/gateway/lookup")
def gateway_lookup_recipient(
    phone: str = Query(..., min_length=10, max_length=16),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Rate-limited GPay-style lookup by mobile number against KavachUPI registered users."""
    return lookup_recipient(db, user, phone)


@router.post("/gateway/payments/initiate", status_code=status.HTTP_201_CREATED)
def gateway_initiate_payment(
    payload: GatewayInitiateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Initiate a registered-recipient payment (fast-track, verified bill, or 1-hour gateway)."""
    if payload.payment_type not in ("STANDARD", "BILL_PAYMENT"):
        raise HTTPException(status_code=400, detail="payment_type must be STANDARD or BILL_PAYMENT.")
    return initiate_gateway_payment(
        db=db,
        sender=user,
        recipient_phone=payload.recipient_phone,
        amount=payload.amount,
        demo_pin=payload.demo_pin,
        idempotency_key=payload.idempotency_key,
        note=payload.note,
        payment_type=payload.payment_type,
        bill_document_id=payload.bill_document_id,
    )


@router.post("/gateway/payments/release-due")
def gateway_release_due(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Trigger release check for all PENDING_RELEASE payments past their 60-minute release_at."""
    released = release_due_payments(db)
    return {"released_count": len(released), "released": released}


@router.get("/gateway/payments/sent")
def gateway_list_sent(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Sender dashboard: list outgoing protected/fast-track gateway payments (auto-releases due ones first)."""
    release_due_payments(db)
    rows = (
        db.query(GatewayPayment)
        .filter(GatewayPayment.sender_id == user.id)
        .order_by(GatewayPayment.created_at.desc())
        .limit(50)
        .all()
    )
    return [serialize_payment(db, r) for r in rows]


@router.get("/gateway/payments/received")
def gateway_list_received(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Recipient dashboard: list incoming pending, released, and frozen gateway payments."""
    release_due_payments(db)
    rows = (
        db.query(GatewayPayment)
        .filter(GatewayPayment.recipient_id == user.id)
        .order_by(GatewayPayment.created_at.desc())
        .limit(50)
        .all()
    )
    return [serialize_payment(db, r) for r in rows]


@router.post("/gateway/payments/{payment_id}/complaint", status_code=status.HTTP_201_CREATED)
def gateway_file_complaint(
    payment_id: str,
    payload: ComplaintCreateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Freeze a pending gateway payment by filing a fraud complaint."""
    return file_fraud_complaint(
        db=db,
        complainant=user,
        payment_id=payment_id,
        category=payload.category,
        description=payload.description,
        evidence_note=payload.evidence_note,
    )


# ---------------------------------------------------------------------------
# AI Bill Payment Upload & Verification
# ---------------------------------------------------------------------------

@router.post("/gateway/bills/verify", status_code=status.HTTP_201_CREATED)
async def gateway_upload_and_verify_bill(
    file: UploadFile = File(...),
    recipient_phone: str = Form(...),
    source_type: str = Form("gallery"),
    is_handwritten: bool = Form(False),
    business_name: Optional[str] = Form(None),
    customer_name: Optional[str] = Form(None),
    gstin: Optional[str] = Form(None),
    business_address: Optional[str] = Form(None),
    invoice_number: Optional[str] = Form(None),
    invoice_date: Optional[str] = Form(None),
    total_amount: Optional[float] = Form(None),
    tax_details: Optional[str] = Form(None),
    ocr_text: Optional[str] = Form(None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Upload a printed/handwritten bill (camera/gallery/PDF) and run AI bill verification checks."""
    recipient_user = find_registered_user_by_phone(db, recipient_phone)
    if not recipient_user:
        raise HTTPException(status_code=404, detail="Recipient is not registered on KavachUPI")

    data = await file.read()
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Bill file exceeds 10 MB limit.")

    doc = verify_and_store_bill(
        db=db,
        user_id=user.id,
        recipient_user_id=recipient_user.id,
        recipient_verified_name=recipient_user.full_name,
        filename=file.filename or "bill_upload",
        content_type=file.content_type or "application/octet-stream",
        source_type=source_type,
        file_bytes=data,
        is_handwritten=is_handwritten,
        business_name=business_name,
        customer_name=customer_name,
        gstin=gstin,
        business_address=business_address,
        invoice_number=invoice_number,
        invoice_date=invoice_date,
        total_amount=total_amount,
        tax_details=tax_details,
        ocr_text=ocr_text,
    )
    serialized = _serialize_bill(doc)
    event_hub.publish("gateway.bill_verified", serialized, target_user_ids={user.id})
    return serialized


@router.get("/gateway/bills")
def gateway_list_bills(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(BillDocument)
        .filter(BillDocument.user_id == user.id)
        .order_by(BillDocument.created_at.desc())
        .limit(50)
        .all()
    )
    return [_serialize_bill(r) for r in rows]


# ---------------------------------------------------------------------------
# Admin Gateway Monitoring, Complaints, Reversals & Bill Verifications
# ---------------------------------------------------------------------------

@router.get("/admin/gateway/overview")
def admin_gateway_overview(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    pending = (
        db.query(GatewayPayment)
        .filter(GatewayPayment.status.in_(["PENDING_RELEASE", "COMPLAINT_PENDING"]))
        .order_by(GatewayPayment.created_at.desc())
        .all()
    )
    complaints = db.query(GatewayComplaint).order_by(GatewayComplaint.created_at.desc()).limit(50).all()
    reversals = db.query(GatewayReversal).order_by(GatewayReversal.created_at.desc()).limit(50).all()
    bills = db.query(BillDocument).order_by(BillDocument.created_at.desc()).limit(50).all()
    return {
        "pending_payments": [serialize_payment(db, p) for p in pending],
        "complaints": [
            {
                "id": c.id,
                "gateway_payment_id": c.gateway_payment_id,
                "category": c.category,
                "description": c.description,
                "evidence_note": c.evidence_note,
                "status": c.status,
                "resolution_note": c.resolution_note,
                "created_at": c.created_at.isoformat(),
                "resolved_at": c.resolved_at.isoformat() if c.resolved_at else None,
            }
            for c in complaints
        ],
        "reversals": [
            {
                "id": r.id,
                "gateway_payment_id": r.gateway_payment_id,
                "amount": float(r.amount),
                "reason": r.reason,
                "created_at": r.created_at.isoformat(),
            }
            for r in reversals
        ],
        "bill_verifications": [_serialize_bill(b) for b in bills],
    }


@router.post("/admin/gateway/complaints/{complaint_id}/resolve")
def admin_resolve_complaint(
    complaint_id: str,
    payload: AdminResolveComplaintRequest,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return resolve_complaint_admin(
        db=db,
        admin=admin,
        complaint_id=complaint_id,
        decision=payload.decision,
        resolution_note=payload.resolution_note,
    )


# ---------------------------------------------------------------------------
# Real-Time Server-Sent Events (SSE) Stream
# ---------------------------------------------------------------------------

def _auth_user_from_token(db: Session, token: str) -> User:
    try:
        payload = decode_access_token(token)
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid SSE token.")
    uid, jti = payload.get("sub"), payload.get("jti")
    if not uid or not jti:
        raise HTTPException(status_code=401, detail="Malformed token.")
    session = (
        db.query(UserSession)
        .filter(UserSession.token_jti_hash == hash_token_jti(jti), UserSession.user_id == uid)
        .first()
    )
    if not session or session.is_revoked:
        raise HTTPException(status_code=401, detail="Session revoked.")
    user = db.query(User).filter(User.id == uid, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found.")
    return user


@router.get("/events/stream")
async def sse_events_stream(
    request: Request,
    token: str = Query(..., description="Bearer JWT passed via query string for EventSource"),
    db: Session = Depends(get_db),
):
    """Real-time SSE stream for instant payment status, countdowns, alerts & complaints."""
    user = _auth_user_from_token(db, token)
    queue = event_hub.subscribe(user.id, getattr(user, "role", "user"))

    async def event_generator():
        try:
            yield f"data: {json.dumps({'event': 'connected', 'user_id': user.id})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=20.0)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            event_hub.unsubscribe(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
