import threading
from collections.abc import Callable
from typing import Any, Literal

import jwt
from jwt import PyJWKClient

from .identity import Identity, Membership
from .organizations import map_organizations, map_roles

TokenRejectedReason = Literal["malformed", "signature", "expired", "not_yet_valid", "issuer", "audience", "type", "organization"]


class TokenRejectedError(Exception):
    """Every token failure is this one class (map to 401). The message is generic on purpose: a 401 never
    says why. The detail lives in `reason` and `__cause__`, for logs only."""

    def __init__(self, reason: TokenRejectedReason):
        super().__init__("access token rejected")
        self.reason = reason


# One JWKS client per URL so its cache survives across requests.
_clients: dict[str, PyJWKClient] = {}
_lock = threading.Lock()


def _keys_for(keys: Callable[[str], Any] | None, jwks_url: str | None) -> Callable[[str], Any]:
    if keys:
        return keys
    if not jwks_url:
        raise ValueError("verify_access_token needs keys or jwks_url")
    with _lock:
        client = _clients.get(jwks_url) or _clients.setdefault(jwks_url, PyJWKClient(jwks_url, timeout=5))
    return lambda token: client.get_signing_key_from_jwt(token).key


_MISSING = {"exp": "expired", "iss": "issuer", "aud": "audience"}


def _reason(err: Exception) -> TokenRejectedReason:
    E = jwt.exceptions
    if isinstance(err, E.ExpiredSignatureError):
        return "expired"
    if isinstance(err, E.ImmatureSignatureError):
        return "not_yet_valid"
    if isinstance(err, E.InvalidIssuerError):
        return "issuer"
    if isinstance(err, E.InvalidAudienceError):
        return "audience"
    if isinstance(err, E.MissingRequiredClaimError):
        return _MISSING.get(err.claim, "malformed")  # type: ignore[return-value]
    if isinstance(err, E.PyJWKClientConnectionError):
        return "malformed"
    if isinstance(err, (E.InvalidSignatureError, E.InvalidAlgorithmError, E.PyJWKClientError)):
        return "signature"
    return "malformed"


def verify_access_token(
    token: str,
    *,
    issuer: str,
    audience: str,
    jwks_url: str | None = None,
    keys: Callable[[str], Any] | None = None,
    clock_tolerance_sec: float = 5,
) -> Identity:
    """Verifies a Keycloak access token (RS256/ES256 only) and builds the same Identity as the cookie path.
    The token must carry exactly one usable org: the one it acts in.

    `keys(token)` returns the verification key (injectable for tests); it wins over `jwks_url`.
    Raises TokenRejectedError for every bad token, ValueError when neither keys nor jwks_url is given.
    """
    resolve_key = _keys_for(keys, jwks_url)
    try:
        payload = jwt.decode(
            token,
            resolve_key(token),
            algorithms=["RS256", "ES256"],
            issuer=issuer,
            audience=audience,
            leeway=clock_tolerance_sec,
            options={"require": ["exp", "sub"], "verify_iat": False},
        )
    except Exception as err:
        raise TokenRejectedError(_reason(err)) from err
    # Keycloak sets the payload `typ`: Bearer for access tokens, ID / Refresh / Offline otherwise.
    if payload.get("typ") != "Bearer":
        raise TokenRejectedError("type")
    orgs = list(map_organizations(payload.get("organization")).items())
    if len(orgs) != 1:
        raise TokenRejectedError("organization")
    alias, org = orgs[0]
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise TokenRejectedError("malformed")

    def s(k: str) -> str | None:
        v = payload.get(k)
        return v if isinstance(v, str) else None

    return Identity(
        user_id=sub,
        org_id=org.id,
        memberships=[Membership(alias, org.id, org.name)],
        roles=map_roles(payload.get("realm_access")),
        email=s("email"),
        name=s("name"),
        via="token",
        client_id=s("azp") or None,
    )
