"""Tiny urllib wrapper: returns (status, body) for any HTTP status, raises OSError on network trouble."""

import http.client
import urllib.error
import urllib.parse
import urllib.request


class _SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    """Like fetch: Authorization and Cookie are not forwarded to a different origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            a, b = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
            try:
                same = (a.scheme, a.hostname, a.port or _PORTS.get(a.scheme)) == (b.scheme, b.hostname, b.port or _PORTS.get(b.scheme))
            except ValueError:  # invalid port in Location: refuse the redirect
                raise urllib.error.URLError("invalid redirect") from None
            if not same:
                for h in ("Authorization", "Cookie"):
                    new.remove_header(h)
        return new


_PORTS = {"http": 80, "https": 443}
_opener = urllib.request.build_opener(_SameOriginRedirect)


def send(method: str, url: str, *, headers: dict[str, str] | None = None, data: bytes | None = None, timeout: float = 30.0):
    req = urllib.request.Request(url, data, headers or {}, method=method)
    try:
        with _opener.open(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read()
        except http.client.HTTPException as e2:
            raise OSError(type(e2).__name__) from None
    except http.client.HTTPException as e:
        raise OSError(type(e).__name__) from None
