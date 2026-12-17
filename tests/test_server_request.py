import pytest

from localvault_sdk.server import (
    AmbiguousCredentialsError,
    Identity,
    Membership,
    NotAMemberError,
    OrgHeaderMissingError,
    ShellOrg,
    ShellSession,
    ShellUser,
    TokenRejectedError,
    UnauthenticatedError,
    resolve_request_identity,
)

KC = "11111111-1111-4111-8111-111111111111"
ORG = "22222222-2222-4222-8222-222222222222"
OTHER = "33333333-3333-4333-8333-333333333333"
SESSION = ShellSession("s", ShellUser("u", KC, [], {"acme": ShellOrg(ORG)}))
TOKEN_ID = Identity(KC, ORG, [Membership("acme", ORG)], [], via="token", client_id="localvault-cli")


class Deps:
    def __init__(self, session=SESSION):
        self.session, self.shell_calls, self.token_calls = session, [], []

    def shell(self, cookie):
        self.shell_calls.append(cookie)
        return self.session

    def token(self, t):
        self.token_calls.append(t)
        if t != "good":
            raise TokenRejectedError("signature")
        return TOKEN_ID

    def go(self, **req):
        return resolve_request_identity(**req, resolve_shell_session=self.shell, verify_token=self.token)


def test_cookie_only_shell_path_header_required():
    d = Deps()
    got = d.go(cookie="c=1", org_header=ORG)
    assert got.via == "session" and got.org_id == ORG and not d.token_calls
    with pytest.raises(OrgHeaderMissingError):
        Deps().go(cookie="c=1")


def test_cookie_without_shell_session():
    with pytest.raises(UnauthenticatedError):
        Deps(None).go(cookie="c=1", org_header=ORG)


def test_bearer_only_header_optional_scheme_case_insensitive():
    d = Deps()
    assert d.go(authorization="Bearer good") == TOKEN_ID
    assert not d.shell_calls
    assert d.go(authorization="bearer good", org_header=ORG).org_id == ORG


def test_bearer_with_different_org_header_is_not_a_member():
    with pytest.raises(NotAMemberError):
        Deps().go(authorization="Bearer good", org_header=OTHER)


def test_cookie_and_bearer_together_refused_nothing_verified():
    d = Deps()
    with pytest.raises(AmbiguousCredentialsError):
        d.go(cookie="c=1", authorization="Bearer good", org_header=ORG)
    assert not d.token_calls and not d.shell_calls


def test_bad_bearer_and_non_bearer_scheme():
    with pytest.raises(TokenRejectedError):
        Deps().go(authorization="Bearer bad")
    d = Deps()
    with pytest.raises(TokenRejectedError):
        d.go(authorization="Basic abc")
    assert not d.token_calls


def test_no_credentials():
    with pytest.raises(UnauthenticatedError):
        Deps().go()
