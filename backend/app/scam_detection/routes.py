"""FastAPI routes for pretrained Kavach Scam Classifier (`/api/scam-detection`)."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_client_ip, get_current_user
from app.models import User
from app.scam_detection.model_loader import model_loader
from app.scam_detection.schemas import (
    ScamAnalyzeRequest,
    ScamAnalyzeResponse,
    ScamHealthResponse,
    ScamHistoryItemResponse,
)
from app.scam_detection.service import analyze_message_service, get_scan_history

router = APIRouter(prefix="/api/scam-detection", tags=["Module 4: Kavach Scam Classifier (ONNX)"])


@router.get("/health", response_model=ScamHealthResponse)
def scam_detection_health():
    """Report model loading status, framework, threshold, and metadata."""
    return ScamHealthResponse(**model_loader.health())


@router.post("/analyze", response_model=ScamAnalyzeResponse)
def analyze_scam_message(
    payload: ScamAnalyzeRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Analyse an SMS, WhatsApp, or payment request message using the pretrained ONNX model."""
    try:
        return analyze_message_service(
            message=payload.message,
            db=db,
            user_id=user.id,
            ip_address=get_client_ip(request),
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Scam detection model unavailable: {exc}",
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to analyse message due to an internal inference error.",
        )


@router.get("/history", response_model=List[ScamHistoryItemResponse])
def scam_detection_history(
    limit: int = 30,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve privacy-minimal scam scan history (no raw message text stored)."""
    return get_scan_history(db=db, user_id=user.id, limit=limit)
