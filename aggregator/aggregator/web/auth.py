"""Console authentication: Active Directory sign-in (auth.ldap, same switch as the manager), DB-backed sessions, CSRF."""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete

from ..db import Database
from ..models import WebSession

COOKIE = "afg_session"
ITERATIONS = 390_000


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Database, username: str) -> tuple[str, WebSession]:
    """Returns (cookie token, session). Only the token's SHA-256 is stored."""
    token = secrets.token_urlsafe(32)
    hours = db.settings.cfg.auth.session_hours
    sess = WebSession(token_sha256=_digest(token), username=username, csrf_token=secrets.token_urlsafe(24),
                      expires_at=datetime.now(timezone.utc) + timedelta(hours=hours))
    with db.session() as s:
        s.execute(delete(WebSession).where(WebSession.expires_at < datetime.now(timezone.utc)))
        s.add(sess)
    return token, sess


def load_session(db: Database, token: str | None) -> WebSession | None:
    if not token or len(token) > 128:
        return None
    with db.session() as s:
        sess = s.get(WebSession, _digest(token))
        if sess is None or sess.expires_at < datetime.now(timezone.utc):
            return None
        return sess


def drop_session(db: Database, token: str | None) -> None:
    if token:
        with db.session() as s:
            s.execute(delete(WebSession).where(WebSession.token_sha256 == _digest(token)))


class DirectoryUnavailable(RuntimeError):
    """The directory could not be reached (not a wrong password)."""


def check_credentials(db: Database, username: str, password: str) -> str | None:
    """The normalised user name when the AD bind succeeds and the user is in auth.ldap.allowed_groups
    (empty list = any directory user); None otherwise. DirectoryUnavailable when AD cannot be reached."""
    import ssl

    import ldap3
    from ldap3.core.exceptions import LDAPBindError, LDAPException
    from ldap3.utils.conv import escape_filter_chars

    cfg = db.settings.cfg.auth.ldap
    user = username.strip().split("\\")[-1].split("@")[0].lower()        # DOMAIN\user, user@domain -> user
    if not user or not password:                                         # empty password = anonymous bind
        return None
    server = ldap3.Server(cfg.server_uri, tls=ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=cfg.ca_file or None),
                          connect_timeout=cfg.timeout_seconds, get_info=ldap3.NONE)
    try:
        conn = ldap3.Connection(server, user=f"{user}@{cfg.domain}", password=password,
                                receive_timeout=cfg.timeout_seconds, raise_exceptions=True)
        if not server.ssl:
            conn.open()
            conn.start_tls()                                             # never send a password in clear text
        conn.bind()
    except LDAPBindError:
        return None
    except LDAPException as exc:
        if "invalidCredentials" in str(exc):
            return None
        raise DirectoryUnavailable(str(exc)) from exc
    try:
        if not cfg.allowed_groups:
            return user
        conn.search(cfg.base_dn, f"(&(objectClass=user)(sAMAccountName={escape_filter_chars(user)}))",
                    attributes=["memberOf"])
        groups = {g.split(",", 1)[0].split("=", 1)[-1].lower()
                  for g in (conn.entries[0].entry_attributes_as_dict.get("memberOf") or [])} if conn.entries else set()
        return user if groups & {g.lower() for g in cfg.allowed_groups} else None
    except LDAPException as exc:
        raise DirectoryUnavailable(str(exc)) from exc
    finally:
        conn.unbind()


def set_session_cookie(response, token: str, settings) -> None:
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=settings.cfg.auth.cookie_secure,
                        max_age=settings.cfg.auth.session_hours * 3600, path="/")
