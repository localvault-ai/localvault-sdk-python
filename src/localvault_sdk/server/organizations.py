"""Keycloak `organization` claim and realm roles, mapped like the shell does.

Claim shape: `{alias: {id: uuid, tenant_id: [uuid], displayName?: [str]}}`. An entry without a well-formed
UUID id or without exactly one valid UUID `tenant_id` is dropped, never passed through and never an error:
an org that cannot be fenced must not reach a service.
"""

import re
from dataclasses import dataclass
from typing import Any

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE)


@dataclass(frozen=True)
class OrgMembership:
    id: str
    #: The tenant this organization belongs to (Keycloak org attribute `tenant_id`), lower-case.
    tenant_id: str
    #: The organization's own name, when Keycloak carries one (`displayName` attribute).
    name: str | None = None


def _is_uuid(v: Any) -> bool:
    return isinstance(v, str) and UUID_RE.match(v) is not None


def map_organizations(claim: Any) -> dict[str, OrgMembership]:
    if not isinstance(claim, dict):
        return {}
    out: dict[str, OrgMembership] = {}
    for alias, value in claim.items():
        if not isinstance(value, dict):
            continue
        oid, tenant = value.get("id"), _tenant_id(value)
        if _is_uuid(oid) and tenant:
            out[alias] = OrgMembership(oid, tenant, _display_name(value))
    return out


def dropped_organization_count(claim: Any, mapped: dict) -> int:
    """How many claim entries map_organizations dropped (for a count-only log line, never names)."""
    return (len(claim) if isinstance(claim, dict) else 0) - len(mapped)


def _tenant_id(value: dict) -> str | None:
    raw = value.get("tenant_id")
    only = (raw[0] if len(raw) == 1 else None) if isinstance(raw, list) else raw
    return only.lower() if _is_uuid(only) else None


def _display_name(value: dict) -> str | None:
    raw = value.get("displayName")
    first = (raw[0] if raw else None) if isinstance(raw, list) else raw
    return first.strip() if isinstance(first, str) and first.strip() else None


def map_roles(realm_access: Any) -> list[str]:
    roles = realm_access.get("roles") if isinstance(realm_access, dict) else None
    return [r for r in roles if isinstance(r, str)] if isinstance(roles, list) else []
