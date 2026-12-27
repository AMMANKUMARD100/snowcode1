"""Cryptographic utilities for password hashing, demo PIN hashing, and JWT sessions."""

from datetime import datetime, timedelta, timezone
import hashlib
import secrets
from typing import Any, Dict, Optional

import bcrypt
import jwt

from app.config import get_settings

settings = get_settings()


def hash_secret(plain_text: str) -> str:
    """Hash a password or demo authorization PIN using bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_text.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_secret(plain_text: str, hashed_text: str) -> bool:
    """Verify a plaintext password or demo PIN against its bcrypt hash."""
    if not plain_text or not hashed_text:
        return False
    try:
        return bcrypt.checkpw(plain_text.encode("utf-8"), hashed_text.encode("utf-8"))
    except ValueError:
        return False


def hash_token_jti(jti: str) -> str:
    """Return a SHA-256 hex digest of a JWT ID for safe storage in user_sessions."""
    return hashlib.sha256(jti.encode("utf-8")).hexdigest()


def create_access_token(
    subject: str,
    expires_delta: Optional[timedelta] = None,
    extra_claims: Optional[Dict[str, Any]] = None,
) -> tuple[str, str, datetime]:
    """Create a signed JWT access token.

    Returns:
        (encoded_jwt, jti, expires_at_utc)
    """
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    jti = secrets.token_urlsafe(24)

    payload: Dict[str, Any] = {
        "sub": str(subject),
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "type": "access",
    }
    if extra_claims:
        payload.update(extra_claims)

    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, jti, expire


def decode_access_token(token: str) -> Dict[str, Any]:
    """Decode and validate a JWT access token."""
    return jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM],
    )
