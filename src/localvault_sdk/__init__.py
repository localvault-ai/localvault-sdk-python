"""Python client for LocalVault."""

from .client import Client, LocalVaultHTTPError
from .login import (
    DeviceLoginError,
    LoginRequiredError,
    LoginResult,
    TokenRefreshError,
    device_login,
    get_access_token,
    logout,
)

__version__ = "0.2.1"
__all__ = [
    "Client",
    "DeviceLoginError",
    "LocalVaultHTTPError",
    "LoginRequiredError",
    "LoginResult",
    "TokenRefreshError",
    "device_login",
    "get_access_token",
    "logout",
]
