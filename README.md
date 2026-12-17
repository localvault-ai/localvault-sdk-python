# localvault-sdk

Python SDK for [LocalVault](https://localvault.ai), the on-premise AI platform by Sacco AI. Same features and version as the JavaScript SDK `@localvault/sdk`. Python 3.10 or newer.

```
pip install localvault-sdk            # client and CLI login, standard library only
pip install localvault-sdk[server]    # adds localvault_sdk.server (PyJWT)
```

```python
from localvault_sdk import Client

lv = Client("https://vault.example.ch", token="...")
print(lv.get("/health"))
```

A non-2xx answer raises `LocalVaultHTTPError` (with `.status`).

## Server: resolving who is calling

`localvault_sdk.server` turns a request into an `Identity` with
`resolve_request_identity(cookie=..., authorization=..., org_header=..., resolve_shell_session=..., verify_token=...)`.
Cookie only uses the shell session, bearer only verifies a Keycloak access token with `verify_access_token` (RS256/ES256, one org per token, JWKS cached per URL). Both together are refused.

```python
from localvault_sdk.server import create_shell_session_resolver, resolve_request_identity, verify_access_token

shell = create_shell_session_resolver(shell_internal_url="http://shell:3001", timeout=2, cache_ttl=10)
verify = lambda t: verify_access_token(
    t,
    issuer="https://auth.example/realms/localvault",
    audience="app",
    jwks_url="https://auth.example/realms/localvault/protocol/openid-connect/certs",
)
identity = resolve_request_identity(cookie=cookie, authorization=auth, org_header=org, resolve_shell_session=shell, verify_token=verify)
```

Pass only the shell's session cookie as `cookie`, not the whole `Cookie` header with unrelated cookies: the session resolver forwards the string it is given to the shell as is, and uses its hash as the cache key.

Map errors to HTTP like this:

| Status | Errors |
| --- | --- |
| 401 | `UnauthenticatedError` (no credentials, no shell session), `TokenRejectedError` (never say why; `reason` is for logs) |
| 400 | `AmbiguousCredentialsError` (cookie and bearer together), `OrgHeaderMissingError` (cookie path without `localvault-org-id`) |
| 403 | `NotAMemberError` (org header not among the caller's orgs, or different from the token org), `NoMembershipError` (no organization at all) |
| 503 | `AuthResolutionError` (shell lookup failed) |

## CLI login

For command-line tools: log in once with the OAuth device flow (RFC 8628), then ask for a token whenever you need one.

```python
from localvault_sdk import device_login, get_access_token, logout

who = dict(issuer="https://auth.example/realms/localvault", client_id="localvault-cli", audience="app-server", org="acme")
device_login(**who, offline=True)  # prints the URL and code on stderr, polls until approved
token = get_access_token(**who)  # refreshes when 60 s or less are left
logout(**who)  # deletes the local entry only
```

- `audience` and `org` must match `[A-Za-z0-9._-]+` (else `TypeError`). `offline=True` adds `offline_access`. Pass `on_prompt` to show the URL yourself.
- Tokens live in `~/.config/localvault/tokens.json` (file 0600, directory 0700, owned by you, not a symlink). The SDK refuses to read a wider or foreign store. One entry per issuer, client, audience and org. The file is byte-compatible with the JavaScript SDK: log in with one, use the token from the other. Tokens never go to stdout, logs or error messages.
- Concurrent `get_access_token` calls in one process share one refresh.

Errors:

| Class | Meaning |
| --- | --- |
| `DeviceLoginError` | `code`: `expired_token`, `access_denied`, `timeout` (the `expires_in` deadline) or `failed` |
| `LoginRequiredError` | no stored session, or the refresh token was rejected (`invalid_grant`): run `device_login` again |
| `TokenRefreshError` | transient refresh failure (network, 5xx, 429): the session is kept, retry later |
