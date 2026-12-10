"""User administration (CRUD). Administrators only.

Roles:
  admin   – full access, including creating / editing / deleting users
  analyst – read-only threat-intel work (dashboards, indicators, adversaries,
            search); cannot manage users or integrations
"""
from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session
from ..database import get_db
from ..deps import require_role
from ..models import User, SearchQuery
from ..schemas import AdminUserCreate, AdminUserUpdate, UserOut
from ..security import hash_password

router = APIRouter(prefix="/api/users", tags=["users"])
admin_only = require_role("admin")


def _get_or_404(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user not found")
    return user


def _other_active_admins(db: Session, exclude_id: int) -> int:
    return db.query(User).filter(User.role == "admin", User.is_active == True, User.id != exclude_id).count()


@router.get("", response_model=list[UserOut])
def list_users(_: User = Depends(admin_only), db: Session = Depends(get_db)):
    return db.query(User).order_by(User.created_at.asc()).all()


@router.post("", response_model=UserOut, status_code=201)
def create_user(payload: AdminUserCreate, _: User = Depends(admin_only), db: Session = Depends(get_db)):
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=409, detail="email already registered")
    user = User(
        email=payload.email,
        hashed_password=hash_password(payload.password),
        full_name=payload.full_name,
        role=payload.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.get("/{user_id}", response_model=UserOut)
def get_user(user_id: int, _: User = Depends(admin_only), db: Session = Depends(get_db)):
    return _get_or_404(db, user_id)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: int, payload: AdminUserUpdate, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    user = _get_or_404(db, user_id)
    losing_admin = (
        user.role == "admin" and user.is_active
        and ((payload.role is not None and payload.role != "admin") or payload.is_active is False)
    )
    if losing_admin:
        if user.id == me.id:
            raise HTTPException(status_code=400, detail="you cannot demote or deactivate your own account")
        if _other_active_admins(db, user.id) == 0:
            raise HTTPException(status_code=400, detail="at least one active administrator must remain")

    if payload.full_name is not None:
        user.full_name = payload.full_name or None
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.password:
        user.hashed_password = hash_password(payload.password)
    db.commit()
    db.refresh(user)
    return user


@router.delete("/{user_id}", status_code=204)
def delete_user(user_id: int, me: User = Depends(admin_only), db: Session = Depends(get_db)):
    user = _get_or_404(db, user_id)
    if user.id == me.id:
        raise HTTPException(status_code=400, detail="you cannot delete your own account")
    if user.role == "admin" and user.is_active and _other_active_admins(db, user.id) == 0:
        raise HTTPException(status_code=400, detail="at least one active administrator must remain")
    # Integrations are org-wide, so the deleted user's connectors (and the intel
    # they ingested) are handed over to the acting admin rather than deleted.
    for src in list(user.sources):
        src.user_id = me.id
    db.flush()
    db.expire(user, ["sources"])
    for q in db.query(SearchQuery).filter(SearchQuery.user_id == user.id).all():
        db.delete(q)
    db.delete(user)
    db.commit()
    return Response(status_code=204)
