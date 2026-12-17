import re
from collections.abc import Callable
from dataclasses import replace

from .identity import Identity, NotAMemberError, resolve_identity
from .session import ShellSession
from .token import TokenRejectedError

_BEARER = re.compile(r"Bearer\s+(\S+)\Z", re.IGNORECASE)


class UnauthenticatedError(Exception):
    """No shell session for the cookie, or no credentials at all (map to 401)."""


class AmbiguousCredentialsError(Exception):
    """Cookie and bearer on the same request: refused rather than guessing which wins (map to 400)."""


def resolve_request_identity(
    *,
    resolve_shell_session: Callable[[str], ShellSession | None],
    verify_token: Callable[[str], Identity],
    cookie: str | None = None,
    authorization: str | None = None,
    org_header: str | None = None,
) -> Identity:
    """Cookie only: the shell path. Bearer only: a verified Keycloak token, whose single org wins and which
    an org header may only repeat. Both: refused."""
    if cookie and authorization:
        raise AmbiguousCredentialsError("send either a cookie or a bearer token, not both")
    if authorization:
        m = _BEARER.match(authorization.strip())
        if not m:
            raise TokenRejectedError("malformed")
        identity = verify_token(m.group(1))
        if org_header and org_header != identity.org_id:
            raise NotAMemberError("caller is not a member of the requested organization")
        return identity
    if cookie:
        session = resolve_shell_session(cookie)
        if session is None:
            raise UnauthenticatedError("no shell session")
        return replace(resolve_identity(session, org_header), via="session")
    raise UnauthenticatedError("no credentials")
