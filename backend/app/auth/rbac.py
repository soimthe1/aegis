"""Roles and permissions. Fixed role definitions in code (auditable, reviewable); users get one role."""
from __future__ import annotations

PERMISSIONS = {
    "dashboard.view": "View dashboards and analytics",
    "exposures.view": "View exposures, vulnerabilities, software and assets",
    "mapping.review": "Decide software mappings and applicability reviews; edit mapping rules",
    "bundles.view": "View bundle imports and feed health",
    "bundles.import": "Import bundles, retry imports",
    "bundles.rollback": "Roll back the latest bundle",
    "remediation.view": "View campaigns, tasks and exceptions",
    "remediation.manage": "Create and update campaigns and tasks",
    "exceptions.request": "Request risk exceptions",
    "exceptions.approve": "Approve, reject and revoke risk exceptions",
    "reports.view": "View and download reports",
    "reports.manage": "Generate reports and manage schedules and saved views",
    "admin.view": "View administration, health and system information",
    "admin.manage": "Change settings, risk model, alert rules, tags, integrations",
    "users.manage": "Manage users and service accounts",
    "audit.view": "View the audit log",
}

_VIEW = {"dashboard.view", "exposures.view", "bundles.view", "remediation.view", "reports.view"}

ROLES: dict[str, dict] = {
    "administrator": {"label": "Administrator", "description": "Full platform access", "permissions": set(PERMISSIONS)},
    "security_analyst": {"label": "Security Analyst", "description": "Analysis, remediation and reporting",
                         "permissions": _VIEW | {"mapping.review", "bundles.import", "remediation.manage",
                                                 "exceptions.request", "reports.manage", "admin.view", "audit.view"}},
    "risk_approver": {"label": "Risk Approver", "description": "Approves exceptions (e.g. CISO)",
                      "permissions": _VIEW | {"exceptions.approve", "reports.manage", "audit.view"}},
    "asset_analyst": {"label": "Asset Analyst", "description": "Asset and software identity focus",
                      "permissions": _VIEW | {"mapping.review"}},
    "read_only": {"label": "Read Only", "description": "View access only", "permissions": set(_VIEW)},
}


def permissions_for(role: str) -> set[str]:
    return set(ROLES.get(role, ROLES["read_only"])["permissions"])


def matrix() -> list[dict]:
    return [{"role": k, "label": v["label"], "description": v["description"],
             "permissions": sorted(v["permissions"])} for k, v in ROLES.items()]
