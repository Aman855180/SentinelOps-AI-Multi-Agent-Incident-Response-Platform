"""
api/security.py
---------------
Authentication, Role-Based Access Control (RBAC), tenant isolation, webhook
HMAC signature verification, and sliding-window rate limiting for FastAPI.
"""

from __future__ import annotations

from collections import deque
import hashlib
import hmac
import json
import os
import threading
import time
from typing import Literal, Optional

from fastapi import Depends, Header, HTTPException, Request, status
from pydantic import BaseModel

Role = Literal["viewer", "operator", "admin"]

ROLE_RANK: dict[str, int] = {
    "viewer": 1,
    "operator": 2,
    "admin": 3,
}


class AuthPrincipal(BaseModel):
    user_id: str
    role: Role
    tenant_id: str = "default"


class AuthConfig:
    """
    Resolves API keys / Bearer tokens to authenticated `AuthPrincipal`s.

    In production (`dev_mode=False`), keys MUST be provided via `API_KEYS_JSON`
    or explicit `api_keys` dict; unconfigured keys fail closed (401/403).
    """

    def __init__(
        self,
        api_keys: Optional[dict[str, AuthPrincipal]] = None,
        *,
        webhook_secret: Optional[str] = None,
        dev_mode: Optional[bool] = None,
    ) -> None:
        self.webhook_secret = webhook_secret or os.environ.get("WEBHOOK_SECRET")
        if dev_mode is None:
            dev_mode = os.environ.get("APP_ENV", "development").lower() != "production"
        self.dev_mode = dev_mode

        if api_keys is not None:
            self._keys = dict(api_keys)
        else:
            raw_env = os.environ.get("API_KEYS_JSON")
            if raw_env:
                parsed = json.loads(raw_env)
                self._keys = {
                    token: AuthPrincipal.model_validate(info)
                    for token, info in parsed.items()
                }
            elif self.dev_mode:
                self._keys = {
                    "dev-viewer-key": AuthPrincipal(user_id="viewer-dev", role="viewer", tenant_id="default"),
                    "dev-operator-key": AuthPrincipal(user_id="oncall-operator", role="operator", tenant_id="default"),
                    "dev-admin-key": AuthPrincipal(user_id="sre-admin", role="admin", tenant_id="default"),
                }
            else:
                self._keys = {}

    def authenticate(self, token: Optional[str]) -> AuthPrincipal:
        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing authentication token (Authorization: Bearer <token> or X-API-Key).",
                headers={"WWW-Authenticate": "Bearer"},
            )
        # Constant-time lookup across configured tokens.
        matched: Optional[AuthPrincipal] = None
        for known_token, principal in self._keys.items():
            if hmac.compare_digest(token, known_token):
                matched = principal
        if matched is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return matched

    def verify_webhook_signature(self, raw_body: bytes, signature_header: Optional[str]) -> None:
        if not self.webhook_secret:
            return
        if not signature_header or not signature_header.startswith("sha256="):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing or invalid webhook signature.")
        expected = "sha256=" + hmac.new(
            self.webhook_secret.encode("utf-8"), raw_body, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, signature_header):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Webhook signature mismatch.")


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def check(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._buckets.setdefault(key, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded.",
                    headers={"Retry-After": str(retry_after)},
                )
            q.append(now)


def extract_token(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> Optional[str]:
    if x_api_key:
        return x_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def make_auth_dependencies(auth_config: AuthConfig, rate_limiter: SlidingWindowRateLimiter):
    def get_current_principal(
        request: Request,
        token: Optional[str] = Depends(extract_token),
    ) -> AuthPrincipal:
        principal = auth_config.authenticate(token)
        client_host = request.client.host if request.client else "unknown"
        rate_limiter.check(f"{principal.tenant_id}:{principal.user_id}:{client_host}")
        return principal

    def require_role(min_role: Role):
        def _dep(principal: AuthPrincipal = Depends(get_current_principal)) -> AuthPrincipal:
            if ROLE_RANK[principal.role] < ROLE_RANK[min_role]:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Role '{principal.role}' lacks required '{min_role}' permission.",
                )
            return principal

        return _dep

    return get_current_principal, require_role
