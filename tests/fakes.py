"""Local http.server fakes. No network."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs


class Clock:
    """Fake epoch-milliseconds clock; sleep(seconds) advances it."""

    def __init__(self, start: float | None = None, advance: bool = True):
        self.advance = advance
        self.t = time.time() * 1000 if start is None else start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        if self.advance:
            self.t += seconds * 1000


def serve(handler_fn):
    """handler_fn(method, path, headers, body_bytes) -> (status, body_bytes|str|dict|None, delay_s) or 'reset'."""
    hits: list[tuple[str, str]] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _do(self):
            n = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(n) if n else b""
            hits.append((self.command, self.path))
            r = handler_fn(self.command, self.path, self.headers, body)
            if r == "reset":
                self.connection.close()
                return
            status, out, *rest = r
            extra = rest[1] if len(rest) > 1 else {}
            if rest and rest[0]:
                time.sleep(rest[0])
            if isinstance(out, (dict, list)):
                out = json.dumps(out)
            if isinstance(out, str):
                out = out.encode()
            self.send_response(status)
            for k, v in extra.items():
                self.send_header(k, v)
            self.send_header("content-length", str(len(out or b"")))
            self.end_headers()
            self.wfile.write(out or b"")

        do_GET = do_POST = _do

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}", hits


class IdP:
    """Fake OIDC provider: discovery, device endpoint, scripted token replies."""

    def __init__(self):
        self.replies: list = []  # (status, obj_or_str) | "reset"
        self.calls: list[dict] = []  # form bodies of /device and /token
        self.token_delay = 0.0
        self.on_token = None  # hook called before the reply is popped
        self.device = {
            "device_code": "DC-secret",
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://auth.example/device",
            "verification_uri_complete": "https://auth.example/device?user_code=ABCD-EFGH",
            "expires_in": 600,
            "interval": 5,
        }
        self.device_reply = None  # override raw (status, body)
        self.srv, self.base, self.hits = serve(self._handle)
        self.issuer = self.base + "/realms/lv"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()

    def token_calls(self):
        return [c for c in self.calls if c["_path"].endswith("/token")]

    def _handle(self, method, path, headers, body):
        if path.endswith("/.well-known/openid-configuration"):
            return 200, {"device_authorization_endpoint": self.issuer + "/device", "token_endpoint": self.issuer + "/token"}
        form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
        form["_path"] = path
        self.calls.append(form)
        if path.endswith("/device"):
            return self.device_reply or (200, self.device)
        if self.on_token:
            hook, self.on_token = self.on_token, None
            hook()
        if not self.replies:
            return 500, "no scripted reply"
        r = self.replies.pop(0)
        if r == "reset":
            return r
        return r[0], r[1], self.token_delay


def ok(at="AT-secret-1", rt="RT-secret-1", exp=300):
    return 200, {"access_token": at, "refresh_token": rt, "expires_in": exp}
