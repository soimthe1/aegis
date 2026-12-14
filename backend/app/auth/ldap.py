"""Active Directory sign-in (auth.mode: ldap).

The user's own credentials are bound over LDAPS (user@domain); no service account is stored. The same
connection reads the user's displayName, mail and group memberships, and the role comes from config
(auth.ldap.user_roles, then group_roles in order, then default_role). An empty result refuses sign-in.
"""
from __future__ import annotations

import ssl
from dataclasses import dataclass

from app.config import settings


class LdapUnavailable(RuntimeError):
    """The directory could not be reached (not a wrong password)."""


@dataclass
class DirectoryUser:
    username: str
    display_name: str
    email: str | None
    groups: list[str]                      # group CNs, lower case


def _cn(dn: str) -> str:
    first = dn.split(",", 1)[0]
    return first.split("=", 1)[1].lower() if first.lower().startswith("cn=") else dn.lower()


def resolve_role(username: str, groups: list[str]) -> str | None:
    cfg = settings.auth.ldap
    role = {k.lower(): v for k, v in cfg.user_roles.items()}.get(username)
    if role:
        return role
    for group, role in cfg.group_roles.items():           # first listed group wins
        if group.lower() in groups:
            return role
    return cfg.default_role or None


def authenticate(username: str, password: str) -> DirectoryUser | None:
    """DirectoryUser on success, None for wrong credentials; LdapUnavailable when AD cannot be reached."""
    import ldap3
    from ldap3.core.exceptions import LDAPBindError, LDAPException
    from ldap3.utils.conv import escape_filter_chars

    cfg = settings.auth.ldap
    username = username.strip().split("\\")[-1].split("@")[0].lower()     # DOMAIN\user, user@domain -> user
    if not username or not password:                                     # empty password = anonymous bind
        return None
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=cfg.ca_file or None)
    server = ldap3.Server(cfg.server_uri, tls=tls, connect_timeout=cfg.timeout_seconds, get_info=ldap3.NONE)
    try:
        conn = ldap3.Connection(server, user=f"{username}@{cfg.domain}", password=password,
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
        raise LdapUnavailable(str(exc)) from exc
    try:
        conn.search(cfg.base_dn, f"(&(objectClass=user)(sAMAccountName={escape_filter_chars(username)}))",
                    attributes=["displayName", "mail", "memberOf"])
        if not conn.entries:
            return None
        e = conn.entries[0].entry_attributes_as_dict
        return DirectoryUser(username=username,
                             display_name=(e.get("displayName") or [username])[0],
                             email=(e.get("mail") or [None])[0],
                             groups=[_cn(g) for g in e.get("memberOf") or []])
    except LDAPException as exc:
        raise LdapUnavailable(str(exc)) from exc
    finally:
        conn.unbind()


if __name__ == "__main__":                                              # self-check of the role resolution
    from app.config import LdapSection
    settings.auth.ldap = LdapSection(user_roles={"Jane.Doe": "administrator"},
                                     group_roles={"Aegis-Analysts": "security_analyst", "Domain Users": "read_only"})
    assert resolve_role("jane.doe", ["domain users"]) == "administrator"
    assert resolve_role("someone", ["domain users", "aegis-analysts"]) == "security_analyst"
    assert resolve_role("someone", ["domain users"]) == "read_only"
    settings.auth.ldap.group_roles = {}
    assert resolve_role("someone", ["domain users"]) is None
    assert _cn("CN=Domain Users,CN=Users,DC=example,DC=local") == "domain users"
    print("ok")
