"""Sign-in / sign-out / current user. Authentication events are audited."""
from __future__ import annotations

import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import audit
from app.auth import ldap
from app.auth.core import COOKIE, Principal, client_ip, create_session, current_principal, verify_password
from app.auth.rbac import ROLES
from app.config import settings
from app.db import get_session
from app.models import UserAccount, UserSession

router = APIRouter(prefix="/api/auth", tags=["auth"])

_fails: dict[str, list[float]] = {}
_fails_lock = threading.Lock()
MAX_FAILS, WINDOW = 5, 900


def _throttled(key: str) -> bool:
    with _fails_lock:
        recent = [t for t in _fails.get(key, []) if time.time() - t < WINDOW]
        _fails[key] = recent
        return len(recent) >= MAX_FAILS


def _failed(key: str) -> None:
    with _fails_lock:
        _fails.setdefault(key, []).append(time.time())


def _set_cookie(resp: Response, token: str) -> None:
    resp.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=settings.auth.cookie_secure,
                    max_age=settings.auth.session_hours * 3600, path="/")


def _me(p: Principal) -> dict:
    return {"username": p.username, "display_name": p.display_name, "role": p.role,
            "role_label": ROLES.get(p.role, {}).get("label", p.role), "title": p.title,
            "permissions": sorted(p.permissions), "csrf_token": p.csrf, "kind": p.kind}


@router.get("/config")
def auth_config():
    return {"mode": settings.auth.mode, "environment_label": settings.app.environment_label}


class Login(BaseModel):
    username: str
    password: str


@router.post("/login")
def login(body: Login, request: Request, response: Response, s: Session = Depends(get_session)):
    if settings.auth.mode != "ldap":
        raise HTTPException(403, "sign-in is off (auth.ldap.enabled is false): the application opens without a login")
    key = f"{body.username.lower()}|{client_ip(request)}"
    if _throttled(key):
        raise HTTPException(429, "too many failed attempts; wait 15 minutes")
    user = s.scalar(select(UserAccount).where(UserAccount.username == body.username.lower()))
    if not (user and user.auth_source == "local"):           # local = break-glass account from create-admin
        return _ldap_login(body, request, response, s, key)
    if user is None or not user.active or not verify_password(body.password, user.password_hash):
        _failed(key)
        audit.record(s, actor=body.username[:128], action="auth.login_failed", entity_type="user",
                     entity_id=body.username[:64], ip=client_ip(request))
        s.commit()
        raise HTTPException(401, "invalid user name or password")
    token, row = create_session(s, user, request)
    audit.record(s, actor=user.username, action="auth.login", entity_type="user", entity_id=user.username,
                 after={"method": "local"}, ip=client_ip(request))
    s.commit()
    _set_cookie(response, token)
    return {"ok": True, "csrf_token": row.csrf_token}


def _ldap_login(body: Login, request: Request, response: Response, s: Session, key: str):
    try:
        found = ldap.authenticate(body.username, body.password)
    except ldap.LdapUnavailable as exc:
        raise HTTPException(503, "the directory (Active Directory) is not reachable; try again later") from exc
    role = ldap.resolve_role(found.username, found.groups) if found else None
    user = found and s.scalar(select(UserAccount).where(UserAccount.username == found.username))
    if found is None or role is None or (user and not user.active):
        _failed(key)
        audit.record(s, actor=body.username[:128], action="auth.login_failed", entity_type="user",
                     entity_id=body.username[:64], ip=client_ip(request),
                     after={"method": "ldap", "reason": "no role for this user" if found and not role else "denied"})
        s.commit()
        if found and role is None:
            raise HTTPException(403, "your account has no role in this application; ask an administrator")
        raise HTTPException(401, "invalid user name or password")
    if user is None:
        user = UserAccount(username=found.username, auth_source="ldap", role=role)
        s.add(user)
        audit.record(s, actor=found.username, action="auth.user_provisioned", entity_type="user",
                     entity_id=found.username, after={"role": role, "source": "ldap"})
    elif user.role != role:                                  # config is the source of truth for roles
        audit.record(s, actor="system", actor_type="system", action="user.updated", entity_type="user", entity_id=user.username,
                     before={"role": user.role}, after={"role": role, "reason": "auth.ldap role mapping"})
    user.role, user.display_name, user.email = role, found.display_name, found.email or user.email
    s.flush()
    token, row = create_session(s, user, request)
    audit.record(s, actor=user.username, action="auth.login", entity_type="user", entity_id=user.username,
                 after={"method": "ldap", "role": role}, ip=client_ip(request))
    s.commit()
    _set_cookie(response, token)
    return {"ok": True, "csrf_token": row.csrf_token}


@router.post("/logout")
def logout(request: Request, response: Response, p: Principal = Depends(current_principal),
           s: Session = Depends(get_session)):
    if p.session_hash:
        s.execute(delete(UserSession).where(UserSession.token_hash == p.session_hash))
    audit.record(s, actor=p.username, action="auth.logout", entity_type="user", entity_id=p.username,
                 ip=client_ip(request))
    s.commit()
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(p: Principal = Depends(current_principal)):
    return _me(p)
