import json

import pytest
from fakes import serve

from localvault_sdk import Client, LocalVaultHTTPError


def test_bearer_auth_json_body_errors():
    def h(method, path, headers, body):
        if path == "/fail":
            return 500, ""
        if method == "POST":
            return 200, json.loads(body)
        return 200, {"path": path, "auth": headers.get("authorization")}

    srv, base, _ = serve(h)
    try:
        c = Client(base + "/", token="t")
        assert c.get("/health") == {"path": "/health", "auth": "Bearer t"}
        assert c.post("x", {"a": 1}) == {"a": 1}
        with pytest.raises(LocalVaultHTTPError, match="HTTP 500"):
            c.get("fail")
        assert "t" != repr(c) and "Bearer" not in repr(c) and "token='t'" not in repr(c)
    finally:
        srv.shutdown()


def test_redirect_to_another_origin_drops_authorization_and_cookie():
    seen = {}

    def evil(method, path, headers, body):
        seen.update(auth=headers.get("authorization"), cookie=headers.get("cookie"))
        return 200, {}

    b, b_base, _ = serve(evil)
    port = b_base.rsplit(":", 1)[1]

    def api(method, path, headers, body):
        if path == "/same":
            return 200, {"auth": headers.get("authorization")}
        return 302, "", 0, {"Location": f"http://localhost:{port}/x"}

    a, a_base, _ = serve(api)
    try:
        c = Client(a_base, token="SECRET")
        c.get("/me")
        assert seen == {"auth": None, "cookie": None}
    finally:
        a.shutdown()
        b.shutdown()


def test_redirect_with_invalid_port_is_refused_as_oserror():
    def api(method, path, headers, body):
        return 302, "", 0, {"Location": "http://localhost:99999/x"}

    a, a_base, _ = serve(api)
    try:
        with pytest.raises(OSError):
            Client(a_base, token="SECRET").get("/me")
    finally:
        a.shutdown()
