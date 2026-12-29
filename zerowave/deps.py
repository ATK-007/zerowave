"""FastAPI dependencies for authentication and RBAC.

When ``AUTH_ENABLED=false`` (default), every request is treated as an
admin on the ``default`` tenant, so existing endpoints keep working
without any credentials.  When ``AUTH_ENABLED=true``, a valid JWT or
API key is required on mutating endpoints.
"""

from __future__ import annotations

from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from zerowave.auth import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    decode_access_token,
    generate_api_key,
    hash_api_key,
    is_auth_enabled,
    role_allows,
)
from zerowave.storage import get_storage

# --------------------------------------------------------------------------- #
# Security schemes
# --------------------------------------------------------------------------- #
bearer_scheme = HTTPBearer(auto_error=False)


# --------------------------------------------------------------------------- #
# Current user resolution
# --------------------------------------------------------------------------- #
async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> dict:
    """Return the authenticated user context: {tenant_id, role, key_id?}.

    When auth is disabled, returns a default admin on the default tenant.
    When auth is enabled, validates either a Bearer JWT or an X-API-Key
    header.
    """
    if not is_auth_enabled():
        return {"tenant_id": "default", "role": "admin", "auth_enabled": False}

    # Try Bearer JWT first
    if credentials:
        payload = decode_access_token(credentials.credentials)
        if payload:
            return {
                "tenant_id": payload.get("tenant_id", "default"),
                "role": payload.get("role", "viewer"),
                "auth_enabled": True,
            }

    # Try X-API-Key header
    api_key = request.headers.get("X-API-Key")
    if api_key:
        storage = get_storage()
        key_record = storage.get_api_key_by_hash(hash_api_key(api_key))
        if key_record:
            storage.update_api_key_last_used(key_record["key_id"])
            return {
                "tenant_id": key_record["tenant_id"],
                "role": key_record["role"],
                "key_id": key_record["key_id"],
                "auth_enabled": True,
            }

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )


# --------------------------------------------------------------------------- #
# Role-based dependencies
# --------------------------------------------------------------------------- #
def require_permission(required: str):
    """Return a FastAPI dependency that checks the user has ``required``."""

    def checker(user: dict = Depends(get_current_user)) -> dict:
        if not role_allows(user["role"], required):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user['role']}' lacks '{required}' permission",
            )
        return user

    return checker


require_viewer = require_permission("read")
require_analyst = require_permission("ingest")
require_admin = require_permission("admin")
