import hashlib
import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .._http import send
from .organizations import _is_uuid


class AuthResolutionError(Exception):
    """Shell unreachable, slow, non-200 or a response that does not validate: one signal on purpose (map to 503)."""


@dataclass(frozen=True)
class ShellOrg:
    id: str
    name: str | None = None


@dataclass(frozen=True)
class ShellUser:
    id: str
    keycloak_id: str
    roles: list[str] = field(default_factory=list)
    organizations: dict[str, ShellOrg] = field(default_factory=dict)
    email: str | None = None
    name: str | None = None


@dataclass(frozen=True)
class ShellSession:
    session_id: str
    user: ShellUser


def _opt_str(v: Any) -> str | None:
    if v is not None and not isinstance(v, str):
        raise TypeError
    return v


def _parse(body: Any) -> ShellSession | None:
    """Shape of the shell's GET /api/auth/get-session; a bare null body means "no session"."""
    if body is None:
        return None
    s, u = body["session"], body["user"]
    if not isinstance(s["id"], str) or not isinstance(u["id"], str) or not u["id"] or not _is_uuid(u["keycloakId"]):
        raise TypeError
    roles = u.get("roles", [])
    if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
        raise TypeError
    orgs = u.get("organizations", {})
    if not isinstance(orgs, dict):
        raise TypeError
    for o in orgs.values():
        if not isinstance(o, dict) or not _is_uuid(o["id"]):
            raise TypeError
    return ShellSession(
        s["id"],
        ShellUser(
            u["id"],
            u["keycloakId"],
            roles,
            {a: ShellOrg(o["id"], _opt_str(o.get("name"))) for a, o in orgs.items()},
            _opt_str(u.get("email")),
            _opt_str(u.get("name")),
        ),
    )


def create_shell_session_resolver(*, shell_internal_url: str, timeout: float, cache_ttl: float) -> Callable[[str], ShellSession | None]:
    """Fail-closed: network failure, timeout, non-200 and an unparseable body all raise AuthResolutionError.

    Returns None when the shell says "no session". `timeout` and `cache_ttl` are in seconds.
    The cache is per resolver, keyed by a hash of the cookie header.
    """
    cache: dict[str, tuple[ShellSession | None, float]] = {}
    lock = threading.Lock()

    def fetch(cookie: str) -> ShellSession | None:
        try:
            status, raw = send("GET", f"{shell_internal_url.rstrip('/')}/api/auth/get-session", headers={"cookie": cookie}, timeout=timeout)
        except OSError as e:
            raise AuthResolutionError("shell session lookup failed") from e
        if status != 200:
            raise AuthResolutionError(f"shell session lookup responded {status}")
        try:
            return _parse(json.loads(raw))
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise AuthResolutionError("shell session response did not match the expected shape") from e

    def resolve(cookie: str) -> ShellSession | None:
        key = hashlib.sha256(cookie.encode()).hexdigest()
        with lock:
            hit = cache.get(key)
        if hit and hit[1] > time.monotonic():
            return hit[0]
        value = fetch(cookie)
        with lock:
            cache[key] = (value, time.monotonic() + cache_ttl)
        return value

    return resolve
