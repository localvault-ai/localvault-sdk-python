"""Server side: turn a request into an Identity. Needs `pip install localvault-sdk[server]` (PyJWT)."""

from .identity import (
    ORG_HEADER,
    Identity,
    Membership,
    NoMembershipError,
    NotAMemberError,
    OrgHeaderMissingError,
    resolve_identity,
)
from .organizations import OrgMembership, dropped_organization_count, map_organizations, map_roles
from .request import AmbiguousCredentialsError, UnauthenticatedError, resolve_request_identity
from .session import AuthResolutionError, ShellOrg, ShellSession, ShellUser, create_shell_session_resolver
from .token import TokenRejectedError, verify_access_token

__all__ = [
    "ORG_HEADER",
    "AmbiguousCredentialsError",
    "AuthResolutionError",
    "Identity",
    "Membership",
    "NoMembershipError",
    "NotAMemberError",
    "OrgHeaderMissingError",
    "OrgMembership",
    "ShellOrg",
    "ShellSession",
    "ShellUser",
    "TokenRejectedError",
    "UnauthenticatedError",
    "create_shell_session_resolver",
    "dropped_organization_count",
    "map_organizations",
    "map_roles",
    "resolve_identity",
    "resolve_request_identity",
    "verify_access_token",
]
