from datetime import datetime, timedelta, timezone
from typing import Any
from jose import jwt, JWTError
from passlib.context import CryptContext
from .config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def create_access_token(
    subject: str,
    extra: dict[str, Any] | None = None,
    session_start: int | None = None,
) -> str:
    """Short-lived token (idle timeout). `ss` = session start (epoch seconds),
    carried across refreshes so the absolute lifetime can be enforced."""
    now = datetime.now(timezone.utc)
    start = session_start or int(now.timestamp())
    hard_stop = datetime.fromtimestamp(start, timezone.utc) + timedelta(minutes=settings.JWT_EXPIRE_MINUTES)
    exp = min(now + timedelta(minutes=settings.SESSION_IDLE_MINUTES), hard_stop)
    payload = {
        **(extra or {}),
        "sub": subject,
        "iat": now,
        "exp": exp,
        "ss": start,
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        return None