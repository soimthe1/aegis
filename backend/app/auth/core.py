"""
Human authentication and API principals. One switch, auth.ldap.enabled:
  true    login page; users sign in with their Active Directory account (app/auth/ldap.py). Accounts created
          with `create-admin` (password stored as scrypt hash) also work: break-glass when AD is down.
  false   no login: every browser is the built-in administrator `admin` (trusted network / single user).
Machine clients use service-account bearer tokens (`Authorization: Bearer pgvm_...`).

Sessions: random 256-bit token in an HttpOnly SameSite=Strict cookie (hash stored server side),
plus a per-session CSRF token that every non-GET request must echo in X-CSRF-Token.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.auth.rbac import permissions_for
from app.config import settings
from app.db import get_session
from app.models import ServiceAccount, UserAccount, UserSession

COOKIE = "pgvm_session"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ---------------------------------------------------------------------------- passwords (scrypt, stdlib)
def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("passwords must be at least 12 characters")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024)
    return f"scrypt$32768$8$1${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str | None) -> bool:
    try:
        algo, n, r, p, salt, dk = (stored or "").split("$")
        if algo != "scrypt":
            return False
        test = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                              maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(test.hex(), dk)
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------- principal
@dataclass
class Principal:
    username: str
    display_name: str
    role: str
    kind: str                              # user | service
    permissions: set[str] = field(default_factory=set)
    user_id: int | None = None
    csrf: str | None = None
    session_hash: str | None = None
    title: str | None = None

    def can(self, perm: str) -> bool:
        return perm in self.permissions


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def create_session(s: Session, user: UserAccount, request: Request) -> tuple[str, UserSession]:
    token = secrets.token_urlsafe(32)
    row = UserSession(token_hash=_hash_token(token), user_id=user.id, csrf_token=secrets.token_urlsafe(24),
                      expires_at=_now() + timedelta(hours=settings.auth.session_hours), ip=client_ip(request),
                      user_agent=(request.headers.get("user-agent") or "")[:255])
    s.add(row)
    user.last_login_at = _now()
    return token, row


def _service_principal(s: Session, token: str) -> Principal | None:
    acct = s.scalar(select(ServiceAccount).where(ServiceAccount.token_hash == _hash_token(token)))
    if acct is None or acct.status != "active" or (acct.expires_at and acct.expires_at < _now()):
        return None
    acct.last_used_at = _now()
    s.commit()
    return Principal(username=f"svc:{acct.name}", display_name=acct.name, role="service", kind="service",
                     permissions=set(acct.permissions or []))


def _open_principal(s: Session) -> Principal:
    """auth.ldap.enabled false: the built-in administrator, created on first use."""
    user = s.scalar(select(UserAccount).where(UserAccount.username == "admin"))
    if user is None:
        user = UserAccount(username="admin", display_name="Administrator", role="administrator", auth_source="none")
        s.add(user)
        audit.record(s, actor="system", actor_type="system", action="auth.user_provisioned", entity_type="user",
                     entity_id="admin", after={"role": "administrator", "source": "no-login mode"})
        s.commit()
    return Principal(user.username, user.display_name, "administrator", "user", permissions_for("administrator"),
                     user.id, title=user.title)


def current_principal(request: Request, s: Session = Depends(get_session)) -> Principal:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        p = _service_principal(s, auth_header[7:].strip())
        if p is None:
            raise HTTPException(401, "invalid or disabled service token")
        return p
    if settings.auth.mode == "none":
        return _open_principal(s)
    token = request.cookies.get(COOKIE)
    if not token:
        raise HTTPException(401, "not signed in")
    row = s.get(UserSession, _hash_token(token))
    if row is None or row.expires_at < _now():
        raise HTTPException(401, "session expired")
    user = s.get(UserAccount, row.user_id)
    if user is None or not user.active:
        raise HTTPException(401, "account disabled")
    if request.method not in SAFE_METHODS:
        sent = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(sent, row.csrf_token):
            raise HTTPException(403, "missing or invalid CSRF token")
    if (_now() - row.last_seen_at).total_seconds() > 60:
        row.last_seen_at = _now()
        s.commit()
    return Principal(user.username, user.display_name, user.role, "user", permissions_for(user.role), user.id,
                     csrf=row.csrf_token, session_hash=row.token_hash, title=user.title)


def require(perm: str):
    def dep(p: Principal = Depends(current_principal)) -> Principal:
        if not p.can(perm):
            raise HTTPException(403, f"permission '{perm}' required")
        return p
    return dep


def new_service_token() -> tuple[str, str, str]:
    """(token shown once, sha256 to store, display prefix)."""
    token = "pgvm_" + secrets.token_urlsafe(32)
    return token, _hash_token(token), token[:10]
