"""Authentication, registration, password, and session management routes."""

from datetime import datetime, timezone
import hashlib
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import (
    get_client_ip,
    get_current_session_and_user,
    get_current_user,
    log_security_event,
    user_to_profile_response,
)
from app.models import (
    MockUpiAccount,
    TransactionLimitConfig,
    TrustedDevice,
    User,
    UserSession,
)
from app.schemas import (
    AuthTokenResponse,
    PasswordChangeRequest,
    UserLoginRequest,
    UserRegisterRequest,
    UserSessionResponse,
)
from app.security import (
    create_access_token,
    hash_secret,
    hash_token_jti,
    verify_secret,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication & Sessions"])


def _build_device_fingerprint(request: Request, provided: str | None) -> str:
    if provided and provided.strip():
        return provided.strip()[:128]
    ua = request.headers.get("user-agent", "unknown")
    return hashlib.sha256(ua.encode("utf-8")).hexdigest()[:32]


def _create_session_and_token(
    db: Session,
    user: User,
    request: Request,
    device_name: str,
    device_fingerprint: str,
) -> AuthTokenResponse:
    ip_addr = get_client_ip(request)
    ua = request.headers.get("user-agent", "unknown")[:255]

    device = (
        db.query(TrustedDevice)
        .filter(
            TrustedDevice.user_id == user.id,
            TrustedDevice.device_fingerprint == device_fingerprint,
        )
        .first()
    )
    if not device:
        device = TrustedDevice(
            user_id=user.id,
            device_name=device_name or "Web Browser",
            device_fingerprint=device_fingerprint,
            device_type="web",
            browser_info=ua[:80],
            ip_address=ip_addr,
            is_trusted=True,
        )
        db.add(device)
        db.flush()
    else:
        device.last_seen_at = datetime.now(timezone.utc)
        device.ip_address = ip_addr

    token, jti, expires_at = create_access_token(subject=user.id)
    session = UserSession(
        user_id=user.id,
        token_jti_hash=hash_token_jti(jti),
        device_id=device.id,
        ip_address=ip_addr,
        user_agent=ua,
        expires_at=expires_at,
    )
    db.add(session)
    return AuthTokenResponse(
        access_token=token,
        expires_at=expires_at,
        user=user_to_profile_response(user),
    )


@router.post("/register", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED)
def register_user(
    payload: UserRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Register a new user, initialize default limits and a mock UPI account."""
    email_lower = payload.email.strip().lower()
    if db.query(User).filter(User.email == email_lower).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )
    if db.query(User).filter(User.phone == payload.phone).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this phone number already exists.",
        )

    user = User(
        full_name=payload.full_name.strip(),
        email=email_lower,
        phone=payload.phone,
        password_hash=hash_secret(payload.password),
    )
    db.add(user)
    db.flush()

    # Default transaction limits
    limits = TransactionLimitConfig(user_id=user.id)
    db.add(limits)

    # Default mock UPI account for demonstration
    handle_base = email_lower.split("@")[0].replace(".", "")[:20] or "user"
    upi_id = f"{handle_base}@kavachupi"
    if db.query(MockUpiAccount).filter(MockUpiAccount.upi_id == upi_id).first():
        upi_id = f"{handle_base}{user.id[:4]}@kavachupi"

    mock_upi = MockUpiAccount(
        user_id=user.id,
        upi_id=upi_id,
        bank_name="Kavach Demo Bank",
        account_number_masked=f"XXXX{payload.phone[-4:]}",
        is_primary=True,
    )
    db.add(mock_upi)

    fingerprint = _build_device_fingerprint(request, payload.device_fingerprint)
    auth_response = _create_session_and_token(
        db=db,
        user=user,
        request=request,
        device_name=payload.device_name or "Primary Web Browser",
        device_fingerprint=fingerprint,
    )

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="USER_REGISTERED",
        description="User account created with default security limits and mock UPI account.",
        ip_address=get_client_ip(request),
        device_info=payload.device_name,
        status_label="success",
    )
    db.commit()
    return auth_response


@router.post("/login", response_model=AuthTokenResponse)
def login_user(
    payload: UserLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Authenticate user with email and password and issue a tracked JWT session."""
    email_lower = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email_lower).first()

    if not user or not verify_secret(payload.password, user.password_hash):
        if user:
            log_security_event(
                db=db,
                user_id=user.id,
                event_type="LOGIN_FAILED",
                description="Failed login attempt with invalid password.",
                ip_address=get_client_ip(request),
                device_info=payload.device_name,
                status_label="warning",
            )
            db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated.",
        )

    fingerprint = _build_device_fingerprint(request, payload.device_fingerprint)
    auth_response = _create_session_and_token(
        db=db,
        user=user,
        request=request,
        device_name=payload.device_name or "Web Browser",
        device_fingerprint=fingerprint,
    )

    log_security_event(
        db=db,
        user_id=user.id,
        event_type="LOGIN_SUCCESS",
        description="User logged in successfully.",
        ip_address=get_client_ip(request),
        device_info=payload.device_name,
        status_label="success",
    )
    db.commit()
    return auth_response


@router.post("/logout", status_code=status.HTTP_200_OK)
def logout_user(
    request: Request,
    auth: tuple[User, UserSession] = Depends(get_current_session_and_user),
    db: Session = Depends(get_db),
):
    """Revoke the current JWT session."""
    user, session = auth
    session.is_revoked = True
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="LOGOUT",
        description="User logged out and current session was revoked.",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    return {"message": "Logged out successfully."}


@router.post("/change-password", status_code=status.HTTP_200_OK)
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Change the user's login password after verifying the current password."""
    if not verify_secret(payload.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )

    user.password_hash = hash_secret(payload.new_password)
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="PASSWORD_CHANGED",
        description="Account login password was updated.",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    return {"message": "Password updated successfully."}


@router.get("/sessions", response_model=List[UserSessionResponse])
def list_sessions(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List all active and recent sessions for the current user."""
    return (
        db.query(UserSession)
        .filter(UserSession.user_id == user.id)
        .order_by(UserSession.created_at.desc())
        .limit(20)
        .all()
    )


@router.delete("/sessions/{session_id}", status_code=status.HTTP_200_OK)
def revoke_session(
    session_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Revoke a specific session by ID."""
    session = (
        db.query(UserSession)
        .filter(UserSession.id == session_id, UserSession.user_id == user.id)
        .first()
    )
    if not session:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")

    session.is_revoked = True
    log_security_event(
        db=db,
        user_id=user.id,
        event_type="SESSION_REVOKED",
        description=f"Session {session_id[:8]}... was revoked.",
        ip_address=get_client_ip(request),
        status_label="success",
    )
    db.commit()
    return {"message": "Session revoked."}
