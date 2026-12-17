"""OAuth device flow (RFC 8628) and the local token store, compatible with @localvault/sdk."""

import json
import math
import os
import re
import secrets
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from ._http import send

# Errors never carry token material: messages use fixed text plus an RFC 6749 error code.


class DeviceLoginError(Exception):
    def __init__(self, code: str, detail: str | None = None):
        super().__init__(f"device login {code}" + (f": {detail}" if detail else ""))
        self.code = code  # expired_token | access_denied | timeout | failed


class TokenRefreshError(Exception):
    """Transient refresh failure (network, 5xx, 429, other 4xx): the stored session is kept, retry later."""

    def __init__(self, detail: str | None = None):
        super().__init__("token refresh failed (retryable)" + (f": {detail}" if detail else ""))


class LoginRequiredError(Exception):
    """No usable stored session: run device_login again."""

    def __init__(self):
        super().__init__("login required: run device_login")


@dataclass(frozen=True)
class LoginResult:
    access_token: str = field(repr=False)


GRANT_DEVICE = "urn:ietf:params:oauth:grant-type:device_code"
_NAME = re.compile(r"[A-Za-z0-9._-]+\Z")
_ERR = re.compile(r"[a-z_]{1,40}\Z")
_now_ms = lambda: time.time() * 1000


def _code(body) -> str | None:
    e = body.get("error") if isinstance(body, dict) else None
    return e if isinstance(e, str) and _ERR.match(e) else None


def _norm(issuer: str, client_id: str, audience: str, org: str):
    if not _NAME.match(org):
        raise TypeError("org must match /^[A-Za-z0-9._-]+$/")
    if not _NAME.match(audience):
        raise TypeError("audience must match /^[A-Za-z0-9._-]+$/")
    return issuer.rstrip("/"), client_id, audience, org


def _store_dir(store_dir: str | None) -> str:
    return store_dir or os.path.join(os.path.expanduser("~"), ".config", "localvault")


def _key(k) -> str:
    # same text as JSON.stringify([issuer, clientId, audience, org])
    return json.dumps(list(k), separators=(",", ":"), ensure_ascii=False)


def _check_owned(path: str, what: str) -> None:
    st = os.lstat(path)
    if os.path.islink(path):
        raise RuntimeError(f"token store {what} is a symlink: {path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise RuntimeError(f"token store {what} is not owned by the current user: {path}")
    if st.st_mode & 0o077:
        raise RuntimeError(f"token store {what} has too wide permissions: {path}")


def _read_store(d: str) -> dict[str, dict[str, Any]]:
    file = os.path.join(d, "tokens.json")
    if not os.path.exists(d):
        return {}
    _check_owned(d, "directory")
    if not os.path.exists(file):
        return {}
    _check_owned(file, "file")
    try:
        with open(file, encoding="utf-8") as f:
            data = json.load(f)
    except ValueError:
        raise RuntimeError(f"token store is not valid JSON: {file}") from None
    if not isinstance(data, dict):
        raise TypeError(f"token store is not valid JSON: {file}")
    return data


def _write_store(d: str, data: dict) -> None:
    if os.path.exists(d):
        _check_owned(d, "directory")
    else:
        os.makedirs(d, mode=0o700)
    os.chmod(d, 0o700)
    tmp = os.path.join(d, f".tokens.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, separators=(",", ":"), ensure_ascii=False))
    os.replace(tmp, os.path.join(d, "tokens.json"))


def _save(d: str, k, entry: dict) -> None:
    _write_store(d, {**_read_store(d), _key(k): entry})


def logout(*, issuer: str, client_id: str, audience: str, org: str, store_dir: str | None = None) -> None:
    """Deletes the local entry only. Server-side revocation is not done here."""
    k = _norm(issuer, client_id, audience, org)
    d = _store_dir(store_dir)
    s = _read_store(d)
    s.pop(_key(k), None)
    _write_store(d, s)


# ---- http


def _post(url: str, body: dict[str, str], deadline: float | None, now: Callable[[], float]):
    left = 30.0 if deadline is None else max(0.001, (deadline - now()) / 1000)
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    return send("POST", url, headers=headers, data=urlencode(body).encode(), timeout=min(30.0, left))


def _json(raw: bytes) -> dict | None:
    try:
        v = json.loads(raw)
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


def _discover(issuer: str) -> tuple[str | None, str]:
    status, raw = send("GET", f"{issuer}/.well-known/openid-configuration", headers={"Accept": "application/json"})
    if not 200 <= status < 300:
        raise RuntimeError(f"discovery failed: HTTP {status}")
    d = _json(raw)
    if not d or not d.get("token_endpoint"):
        raise RuntimeError("discovery: no token_endpoint")
    return d.get("device_authorization_endpoint"), d["token_endpoint"]


def _to_entry(b: dict | None, now: float, prev_refresh: str | None = None) -> dict | None:
    if not b or not isinstance(b.get("access_token"), str) or not b["access_token"]:
        return None
    exp = b.get("expires_in")
    exp = exp if isinstance(exp, (int, float)) and not isinstance(exp, bool) else 300
    at = now + exp * 1000
    e: dict[str, Any] = {"access_token": b["access_token"]}
    rt = prev_refresh if b.get("refresh_token") is None else b["refresh_token"]
    if rt is not None:
        e["refresh_token"] = rt
    e["expires_at"] = int(at) if at == int(at) else at
    return e


# ---- flows


def device_login(
    *,
    issuer: str,
    client_id: str,
    audience: str,
    org: str,
    offline: bool,
    on_prompt: Callable[[str], None] | None = None,
    store_dir: str | None = None,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], float] = _now_ms,
) -> LoginResult:
    """RFC 8628 device authorization grant. Stores the tokens and returns the access token.

    `sleep` takes seconds, `now` returns epoch milliseconds (both injectable for tests).
    """
    k = _norm(issuer, client_id, audience, org)
    issuer = k[0]
    device, token = _discover(issuer)
    if not device:
        raise RuntimeError("discovery: no device_authorization_endpoint")
    scope = " ".join(["openid", f"organization:{org}", audience, *(["offline_access"] if offline else [])])

    status, raw = _post(device, {"client_id": client_id, "scope": scope}, None, now)
    if not 200 <= status < 300:
        raise DeviceLoginError("failed", f"device endpoint HTTP {status}")
    d = _json(raw)
    if not d or not d.get("device_code") or not d.get("user_code") or not d.get("verification_uri"):
        raise DeviceLoginError("failed", "invalid device response")

    if d.get("verification_uri_complete"):
        text = f"Open {d['verification_uri_complete']} to sign in (code {d['user_code']}).\n"
    else:
        text = f"Open {d['verification_uri']} and enter the code {d['user_code']}.\n"
    (on_prompt or sys.stderr.write)(text)

    expires_in = 600 if d.get("expires_in") is None else d["expires_in"]
    interval = 5 if d.get("interval") is None else d["interval"]
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in (expires_in, interval)):
        raise DeviceLoginError("failed", "invalid device response")
    # ponytail: cap at one day; also keeps huge ints away from math.isfinite (OverflowError)
    if any(v <= 0 or v > 86400 or not math.isfinite(v) for v in (expires_in, interval)):
        raise DeviceLoginError("failed", "invalid device response")
    deadline = now() + expires_in * 1000
    interval = float(interval)
    while True:
        sleep(interval)
        if now() >= deadline:
            raise DeviceLoginError("timeout")
        try:
            status, raw = _post(token, {"grant_type": GRANT_DEVICE, "device_code": d["device_code"], "client_id": client_id}, deadline, now)
        except OSError:
            interval *= 2  # RFC 8628 3.5: back off on connection trouble, until the deadline
            continue
        body = _json(raw)
        if 200 <= status < 300:
            e = _to_entry(body, now())
            if not e:
                raise DeviceLoginError("failed", "invalid token response")
            _save(_store_dir(store_dir), k, e)
            return LoginResult(e["access_token"])
        err = _code(body)
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            interval += 5
        elif err in ("expired_token", "access_denied"):
            raise DeviceLoginError(err)
        else:
            raise DeviceLoginError("failed", err or f"token endpoint HTTP {status}")


_inflight: dict[str, Future] = {}
_mu = threading.Lock()


def get_access_token(
    *,
    issuer: str,
    client_id: str,
    audience: str,
    org: str,
    store_dir: str | None = None,
    now: Callable[[], float] = _now_ms,
) -> str:
    """A valid access token, refreshed when 60 s or less are left. Concurrent calls share one refresh."""
    k = _norm(issuer, client_id, audience, org)
    d = _store_dir(store_dir)
    ident = f"{d}\0{_key(k)}"
    with _mu:
        fut = _inflight.get(ident)
        leader = fut is None
        if leader:
            fut = _inflight[ident] = Future()
    if leader:
        try:
            fut.set_result(_fetch_token(k, d, now))
        except BaseException as e:  # noqa: BLE001
            fut.set_exception(e)
        finally:
            with _mu:
                _inflight.pop(ident, None)
    return fut.result()


def _fetch_token(k, d: str, now: Callable[[], float]) -> str:
    kk = _key(k)
    e = _read_store(d).get(kk)
    if not e:
        raise LoginRequiredError()
    if e["expires_at"] - now() > 60_000:
        return e["access_token"]

    def gone():
        logout(issuer=k[0], client_id=k[1], audience=k[2], org=k[3], store_dir=d)
        raise LoginRequiredError()

    attempt = 0
    while True:
        sent = e.get("refresh_token")
        if not sent:
            gone()
        try:
            _, token = _discover(k[0])
            status, raw = _post(token, {"grant_type": "refresh_token", "refresh_token": sent, "client_id": k[1]}, None, now)
        except Exception:  # noqa: BLE001
            raise TokenRefreshError("network") from None
        body = _json(raw)
        if 200 <= status < 300:
            nxt = _to_entry(body, now(), sent)
            if not nxt:
                raise TokenRefreshError("invalid response")
            _save(d, k, nxt)
            return nxt["access_token"]
        if status != 400 or _code(body) != "invalid_grant":
            raise TokenRefreshError(f"HTTP {status}")
        # invalid_grant: maybe another process rotated the token meanwhile. Re-read before giving up.
        cur = _read_store(d).get(kk)
        if not cur or cur.get("refresh_token") == sent or attempt > 0:
            gone()
        if cur["expires_at"] - now() > 60_000:
            return cur["access_token"]
        e = cur
        attempt += 1
