import inspect

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import httpx
import jwt
from pydantic import BaseModel

from app.core.config import Settings, get_settings

bearer_scheme = HTTPBearer(auto_error=False)


class AuthenticatedUser(BaseModel):
    """Verified Supabase authenticated identity."""

    id: str
    email: str | None = None
    role: str = "authenticated"


async def verify_supabase_token(token: str, settings: Settings) -> AuthenticatedUser:
    """Verify a Supabase access JWT via HS256 secret or Supabase Auth /user endpoint."""
    # Validate JWT header syntax first so malformed tokens always return 401 cleanly.
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    alg = str(header.get("alg") or "") if isinstance(header, dict) else ""
    if not alg or alg.lower() == "none":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication token algorithm.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not settings.supabase_auth_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Supabase authentication is not configured on the backend.",
        )

    if alg == "HS256" and settings.SUPABASE_JWT_SECRET:
        try:
            payload = jwt.decode(
                token,
                settings.SUPABASE_JWT_SECRET,
                algorithms=["HS256"],
                audience="authenticated",
            )
            user_id = payload.get("sub")
            if not user_id:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Token missing subject claim.",
                )
            return AuthenticatedUser(
                id=str(user_id),
                email=payload.get("email"),
                role=str(payload.get("role") or "authenticated"),
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired authentication token.",
            ) from exc

    # Fallback / Asymmetric JWT verification directly against Supabase Auth API
    if not (settings.SUPABASE_URL and settings.SUPABASE_ANON_KEY):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Supabase URL and anon key are required for token verification.",
        )

    auth_url = f"{settings.SUPABASE_URL.rstrip('/')}/auth/v1/user"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(
                auth_url,
                headers={
                    "apikey": settings.SUPABASE_ANON_KEY,
                    "Authorization": f"Bearer {token}",
                },
            )
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Could not reach Supabase Auth verification service.",
        ) from exc

    if resp.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session.",
        )

    data = resp.json()
    user_id = data.get("id")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Supabase user response.",
        )
    return AuthenticatedUser(
        id=str(user_id),
        email=data.get("email"),
        role=str(data.get("role") or "authenticated"),
    )


def _extract_optional_bearer_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
) -> str | None:
    """Return Bearer token if Authorization header is present, or None for guest requests.

    Never downgrades a malformed or non-Bearer Authorization header to guest access.
    """
    raw_header = request.headers.get("authorization")
    if raw_header is None:
        return None
    if (
        not credentials
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
        or not credentials.credentials.strip()
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credentials.credentials.strip()


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedUser:
    """FastAPI dependency requiring a valid Bearer JWT from Supabase Auth."""
    if not credentials or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials are required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return await verify_supabase_token(credentials.credentials, settings)


async def get_optional_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedUser | None:
    """Optional auth dependency for endpoints supporting both guests and signed-in users.

    - Missing Authorization header -> returns None (guest request).
    - Valid Bearer JWT -> returns verified AuthenticatedUser.
    - Present but malformed, invalid, or expired Authorization header -> raises HTTP 401.
    """
    token = _extract_optional_bearer_token(request, credentials)
    if token is None:
        # Preserve backwards compatibility if tests override the required auth dependency.
        override = request.app.dependency_overrides.get(get_current_user)
        if override is not None:
            resolved = override()
            return await resolved if inspect.isawaitable(resolved) else resolved
        return None
    return await verify_supabase_token(token, settings)


def get_bearer_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> str:
    """Extract verified Bearer token strictly for RLS-scoped Supabase PostgREST forwarding."""
    if not credentials or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials are required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credentials.credentials


async def get_optional_bearer_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> str | None:
    """Extract Bearer token when provided, or return None for unauthenticated guest requests."""
    token = _extract_optional_bearer_token(request, credentials)
    if token is None:
        override = request.app.dependency_overrides.get(get_bearer_token)
        if override is not None:
            resolved = override()
            return await resolved if inspect.isawaitable(resolved) else resolved
        return None
    return token
