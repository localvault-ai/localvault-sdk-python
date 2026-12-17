import json

from ._http import send


class LocalVaultHTTPError(Exception):
    def __init__(self, method: str, path: str, status: int):
        super().__init__(f"LocalVault {method} {path}: HTTP {status}")
        self.status = status


class Client:
    def __init__(self, base_url: str, token: str | None = None, timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def __repr__(self) -> str:
        return f"Client({self.base_url!r}, token={'***' if self.token else None})"

    def request(self, method: str, path: str, body=None):
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        status, raw = send(method, self.base_url + "/" + path.lstrip("/"), headers=headers, data=data, timeout=self.timeout)
        if not 200 <= status < 300:
            raise LocalVaultHTTPError(method, path, status)
        return json.loads(raw) if raw else None

    def get(self, path: str):
        return self.request("GET", path)

    def post(self, path: str, body=None):
        return self.request("POST", path, body)
