from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from ..config import settings
from ..database import get_db
from ..models import User
from ..schemas import UserCreate, UserOut, TokenOut
from ..security import hash_password, verify_password, create_access_token, decode_token
from ..deps import get_current_user, oauth2_scheme

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _issue(user: User, session_start: int | None = None) -> TokenOut:
    token = create_access_token(subject=user.email, extra={"role": user.role}, session_start=session_start)
    return TokenOut(
        access_token=token,
        expires_in=settings.SESSION_IDLE_MINUTES * 60,
        user=user,
    )


@router.get("/config")
def auth_config():
    """Public: lets the login page know what is enabled."""
    return {
        "allow_self_registration": settings.ALLOW_SELF_REGISTRATION,
        "idle_timeout_minutes": settings.SESSION_IDLE_MINUTES,
    }


@router.post("/register", response_model=TokenOut, status_code=201)
def register(payload: UserCreate, db: Session = Depends(get_db)):
    if not settings.ALLOW_SELF_REGISTRATION:
        raise HTTPException(status_code=403, detail="self-registration is disabled; ask an administrator for an account")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=409, detail="email already registered")
    user = User(
        email=payload.email,
        hashed_password=hash_password(payload.password),
        full_name=payload.full_name,
        role="analyst",
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return _issue(user)


@router.post("/login", response_model=TokenOut)
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == form.username, User.is_active == True).first()
    if not user or not verify_password(form.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return _issue(user)


@router.post("/refresh", response_model=TokenOut)
def refresh(token: str | None = Depends(oauth2_scheme), user: User = Depends(get_current_user)):
    """Extend an active session by another idle window. Called by the client
    only while the analyst is interacting; the absolute lifetime still applies."""
    payload = decode_token(token) or {}
    return _issue(user, session_start=payload.get("ss"))


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user
