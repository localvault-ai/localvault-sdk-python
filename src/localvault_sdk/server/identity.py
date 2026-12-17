from dataclasses import dataclass, field

from .session import ShellSession

ORG_HEADER = "localvault-org-id"


class NoMembershipError(Exception):
    pass


class OrgHeaderMissingError(Exception):
    """Cookie path without the `localvault-org-id` header (map to 400)."""


class NotAMemberError(Exception):
    """Org header not among the caller's orgs, or different from the token org (map to 403)."""


@dataclass
class Membership:
    alias: str
    id: str
    name: str | None = None


@dataclass
class Identity:
    """Who the caller is for this request, and the one org it acts in."""

    user_id: str
    org_id: str
    memberships: list[Membership]
    roles: list[str] = field(default_factory=list)
    email: str | None = None
    name: str | None = None
    #: How the caller authenticated; None on identities built by resolve_identity alone.
    via: str | None = None  # "session" | "token"
    #: For tokens, the OAuth client that obtained it (`azp`), for audit.
    client_id: str | None = None


def resolve_identity(session: ShellSession, claimed_org_id: str | None) -> Identity:
    """The org header is an assertion: it becomes an org id only when found in the memberships the
    shell vouched for. A missing header is refused even with a single membership."""
    memberships = [Membership(alias, o.id, o.name or None) for alias, o in session.user.organizations.items()]
    if not memberships:
        raise NoMembershipError("caller belongs to no organization")
    if not claimed_org_id:
        raise OrgHeaderMissingError(f"specify the {ORG_HEADER} header")
    if not any(m.id == claimed_org_id for m in memberships):
        raise NotAMemberError("caller is not a member of the requested organization")
    u = session.user
    return Identity(u.keycloak_id, claimed_org_id, memberships, u.roles, u.email, u.name)
