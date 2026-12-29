"""Authentication and authorization dependency for SENTRA administrative REST endpoints."""

import hmac
import os
from typing import Optional

from fastapi import HTTPException, Request

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver", "testclient"})


def _extract_presented_key(request: Request) -> Optional[str]:
    auth = request.headers.get("authorization")
    if auth:
        parts = auth.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    header_key = request.headers.get("x-sentra-admin-key")
    if header_key and header_key.strip():
        return header_key.strip()
    return None


def require_admin_auth(request: Request) -> None:
    """Enforce API-key auth when configured, or loopback-only access in local dev mode.

    Environment variables:
    - SENTRA_ADMIN_API_KEY: When set, every request must present a matching Bearer token
      or X-Sentra-Admin-Key header (verified with constant-time hmac.compare_digest).
    - SENTRA_ADMIN_AUTH_REQUIRED: When set to "true"/"1", requests fail closed (503) if
      no SENTRA_ADMIN_API_KEY is configured.
    """
    configured_key = os.getenv("SENTRA_ADMIN_API_KEY", "").strip()
    force_required = os.getenv("SENTRA_ADMIN_AUTH_REQUIRED", "").strip().lower() in {"1", "true", "yes"}

    if configured_key:
        presented = _extract_presented_key(request)
        if not presented:
            raise HTTPException(
                status_code=401,
                detail={"code": "admin_auth_required", "message": "Administrator credentials are required."},
            )
        if not hmac.compare_digest(presented, configured_key):
            raise HTTPException(
                status_code=403,
                detail={"code": "admin_auth_invalid", "message": "Administrator credentials are invalid."},
            )
        return

    if force_required:
        raise HTTPException(
            status_code=503,
            detail={"code": "admin_auth_unconfigured", "message": "Admin authentication is required but not configured."},
        )

    client_host = request.client.host if request.client else ""
    if client_host not in LOOPBACK_HOSTS:
        raise HTTPException(
            status_code=403,
            detail={"code": "admin_local_only", "message": "Administrative endpoints allow loopback access only without an API key."},
        )
