import pytest

from localvault_sdk.server import (
    Identity,
    Membership,
    NoMembershipError,
    NotAMemberError,
    OrgHeaderMissingError,
    ShellOrg,
    ShellSession,
    ShellUser,
    resolve_identity,
)

KC = "11111111-1111-4111-8111-111111111111"
ORG = "22222222-2222-4222-8222-222222222222"
OTHER = "33333333-3333-4333-8333-333333333333"


def session(orgs, roles=()):
    return ShellSession("s", ShellUser("u", KC, list(roles), orgs, "a@example.test", "A"))


def test_no_membership():
    with pytest.raises(NoMembershipError):
        resolve_identity(session({}), ORG)


def test_header_missing():
    with pytest.raises(OrgHeaderMissingError):
        resolve_identity(session({"acme": ShellOrg(ORG)}), None)
    with pytest.raises(OrgHeaderMissingError):
        resolve_identity(session({"acme": ShellOrg(ORG)}), "")


def test_not_a_member():
    with pytest.raises(NotAMemberError):
        resolve_identity(session({"acme": ShellOrg(ORG)}), OTHER)


def test_valid_org():
    got = resolve_identity(session({"acme": ShellOrg(ORG, "Acme"), "beta": ShellOrg(OTHER)}, ["admin"]), ORG)
    assert got == Identity(
        user_id=KC,
        org_id=ORG,
        memberships=[Membership("acme", ORG, "Acme"), Membership("beta", OTHER)],
        email="a@example.test",
        name="A",
        roles=["admin"],
    )
