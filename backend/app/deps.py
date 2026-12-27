"""Shared FastAPI dependencies and audit logging helpers."""

from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import SecurityActivityLog, User, UserSession
from app.schemas import UserProfileResponse
from app.security import decode_access_token, hash_token_jti

bearer_scheme = HTTPBearer(auto_error=False)


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def log_security_event(
    db: Session,
    user_id: str,
    event_type: str,
    description: str,
    ip_address: Optional[str] = None,
    device_info: Optional[str] = None,
    status_label: str = "success",
) -> SecurityActivityLog:
    """Persist a security audit log entry (never include raw passwords or PINs)."""
    entry = SecurityActivityLog(
        user_id=user_id,
        event_type=event_type,
        description=description,
        ip_address=ip_address,
        device_info=device_info,
        status=status_label,
    )
    db.add(entry)
    return entry


def user_to_profile_response(user: User) -> UserProfileResponse:
    return UserProfileResponse(
        id=user.id,
        full_name=user.full_name,
        email=user.email,
        phone=user.phone,
        has_demo_pin=bool(user.demo_pin_hash),
        demo_pin_updated_at=user.demo_pin_updated_at,
        is_active=user.is_active,
        is_frozen=bool(getattr(user, "is_frozen", False)),
        role=getattr(user, "role", "user"),
        created_at=user.created_at,
    )


def get_current_session_and_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> tuple[User, UserSession]:
    """Authenticate Bearer JWT and verify active server-side session."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    try:
        payload = decode_access_token(token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please log in again.",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        )

    user_id = payload.get("sub")
    jti = payload.get("jti")
    if not user_id or not jti:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication token.",
        )

    jti_hash = hash_token_jti(jti)
    session = (
        db.query(UserSession)
        .filter(UserSession.token_jti_hash == jti_hash, UserSession.user_id == user_id)
        .first()
    )
    if not session or session.is_revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked or does not exist.",
        )

    expires_at = session.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please log in again.",
        )

    user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive.",
        )

    return user, session


def get_current_user(
    auth: tuple[User, UserSession] = Depends(get_current_session_and_user),
) -> User:
    return auth[0]


def require_admin(user: User = Depends(get_current_user)) -> User:
    """Enforce role-based access control for admin-only monitoring endpoints."""
    if getattr(user, "role", "user") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required.",
        )
    return user
