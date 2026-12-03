from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.core.security import ADMIN, create_token, current_user, hash_password, verify_password
from app.db import get_db
from app.models import AuditLog, User
from app.schemas import UserIn, UserPatch

router = APIRouter(prefix="/api", tags=["auth"])


def user_out(u: User) -> dict:
    return {"id": u.id, "username": u.username, "email": u.email, "role": u.role, "is_active": u.is_active}


@router.post("/auth/login")
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == form.username.strip().lower()).first()
    if not user or not user.is_active or not verify_password(form.password, user.password_hash):
        db.add(AuditLog(user_id=user.id if user else None, action="LOGIN_FAILED", target=form.username[:150]))
        db.commit()
        raise HTTPException(401, "Invalid credentials")      # same message whether or not the user exists
    db.add(AuditLog(user_id=user.id, action="LOGIN", target=user.username))
    db.commit()
    return {"access_token": create_token(user), "token_type": "bearer", "user": user_out(user)}


@router.get("/auth/me")
def me(user: User = Depends(current_user)):
    return user_out(user)


@router.get("/users")
def list_users(db: Session = Depends(get_db), _=Depends(ADMIN)):
    return [user_out(u) for u in db.query(User).order_by(User.id)]


@router.post("/users", status_code=201)
def create_user(body: UserIn, db: Session = Depends(get_db), admin=Depends(ADMIN)):
    if db.query(User).filter((User.username == body.username) | (User.email == body.email)).first():
        raise HTTPException(409, "Username or email already exists")
    u = User(username=body.username, email=body.email, role=body.role, password_hash=hash_password(body.password))
    db.add(u)
    db.add(AuditLog(user_id=admin.id, action="USER_CREATE", target=body.username))
    db.commit()
    return user_out(u)


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: UserPatch, db: Session = Depends(get_db), admin=Depends(ADMIN)):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "User not found")
    if u.id == admin.id and (body.is_active is False or (body.role and body.role != "admin")):
        raise HTTPException(409, "You cannot deactivate or demote your own account")
    for k in ("role", "is_active"):
        if getattr(body, k) is not None:
            setattr(u, k, getattr(body, k))
    if body.password:
        u.password_hash = hash_password(body.password)
    db.add(AuditLog(user_id=admin.id, action="USER_UPDATE", target=u.username))
    db.commit()
    return user_out(u)
