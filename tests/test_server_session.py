import copy
import json

import pytest
from fakes import serve

from localvault_sdk.server import AuthResolutionError, create_shell_session_resolver

KC = "11111111-1111-4111-8111-111111111111"
ORG = "22222222-2222-4222-8222-222222222222"
VALID = {
    "session": {"id": "s1"},
    "user": {
        "id": "u1",
        "keycloakId": KC,
        "email": "a@example.test",
        "name": "A",
        "roles": ["admin"],
        "organizations": {"acme": {"id": ORG, "name": "Acme"}},
    },
}


@pytest.fixture
def stub():
    servers = []

    def make(fn):
        srv, base, hits = serve(fn)
        servers.append(srv)
        return base, hits

    yield make
    for s in servers:
        s.shutdown()
        s.server_close()


def mk(url):
    return create_shell_session_resolver(shell_internal_url=url, timeout=0.15, cache_ttl=10)


def test_returns_session_and_forwards_cookie(stub):
    seen = []
    url, _ = stub(lambda m, p, h, b: (seen.append((p, h.get("cookie"))), (200, VALID))[1])
    s = mk(url)("a=b")
    assert s.user.keycloak_id == KC and s.user.organizations["acme"].name == "Acme" and s.user.roles == ["admin"]
    assert seen == [("/api/auth/get-session", "a=b")]


def test_null_body_means_no_session(stub):
    url, _ = stub(lambda *a: (200, "null"))
    assert mk(url)("a=b") is None


@pytest.mark.parametrize(
    "reply",
    [(500, ""), (200, "<html>"), (200, json.dumps({"session": {"id": "s"}})), (200, "[]")],
    ids=["500", "non-json", "no-user", "array"],
)
def test_fail_closed(stub, reply):
    url, _ = stub(lambda *a: reply)
    with pytest.raises(AuthResolutionError):
        mk(url)("a=b")


def test_timeout(stub):
    url, _ = stub(lambda *a: (200, "null", 0.6))
    with pytest.raises(AuthResolutionError):
        mk(url)("a=b")


def test_connection_refused(stub):
    # closed port: nothing listens
    with pytest.raises(AuthResolutionError):
        mk("http://127.0.0.1:1")("a=b")


def test_missing_keycloak_id_or_bad_org_uuid_rejected(stub):
    bad = copy.deepcopy(VALID)
    del bad["user"]["keycloakId"]
    url, _ = stub(lambda *a: (200, bad))
    with pytest.raises(AuthResolutionError):
        mk(url)("a=b")
    bad2 = copy.deepcopy(VALID)
    bad2["user"]["organizations"]["acme"]["id"] = "not-a-uuid"
    url2, _ = stub(lambda *a: (200, bad2))
    with pytest.raises(AuthResolutionError):
        mk(url2)("a=b")


def test_caches_per_cookie_within_ttl(stub):
    url, hits = stub(lambda *a: (200, VALID))
    r = mk(url)
    r("a=b")
    r("a=b")
    assert len(hits) == 1
    r("a=c")
    assert len(hits) == 2


def test_no_session_is_cached_too_and_errors_are_not(stub):
    url, hits = stub(lambda *a: (200, "null"))
    r = mk(url)
    r("a=b")
    r("a=b")
    assert len(hits) == 1
    url2, hits2 = stub(lambda *a: (500, ""))
    r2 = mk(url2)
    for _ in range(2):
        with pytest.raises(AuthResolutionError):
            r2("a=b")
    assert len(hits2) == 2


@pytest.mark.parametrize("status", ["200 OK", "502 Bad Gateway"])
def test_truncated_body_is_an_auth_resolution_error(status):
    import socket
    import threading

    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(1)

    def run():
        c, _ = ls.accept()
        c.recv(4096)
        c.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 100\r\n\r\n{{".encode())
        c.close()

    threading.Thread(target=run, daemon=True).start()
    with pytest.raises(AuthResolutionError):
        mk(f"http://127.0.0.1:{ls.getsockname()[1]}")("a=b")
    ls.close()
