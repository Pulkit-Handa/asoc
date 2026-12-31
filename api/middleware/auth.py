"""Authenticate API requests with an access token or an ingestion key."""

from secrets import compare_digest

from fastapi import Request
from fastapi.responses import JSONResponse
from jose import JWTError, jwt
from starlette.middleware.base import BaseHTTPMiddleware

from config.settings import cfg
from data.postgres.models import UserRole

PUBLIC_PATHS = {
    "/", "/health", "/health/ready", "/metrics", "/docs", "/docs/oauth2-redirect",
    "/redoc", "/openapi.json", "/auth/login", "/auth/refresh", "/auth/logout",
}


class JWTAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path in PUBLIC_PATHS:
            return await call_next(request)

        auth_header = request.headers.get("Authorization", "")
        scheme, _, credential = auth_header.partition(" ")
        principal = None

        if not auth_header and cfg.asoc_dev_mode:
            principal = {"username": "dev_user", "role": UserRole.ADMIN}
        elif scheme.lower() == "apikey":
            if any(compare_digest(credential.encode(), key.encode()) for key in cfg.api_keys_set):
                principal = {"username": "ingestion_key", "role": UserRole.ANALYST}
                if not (request.method == "POST" and request.url.path == "/alerts"):
                    return JSONResponse({"detail": "API key permits alert ingestion only"}, 403)
            else:
                return JSONResponse({"detail": "Invalid API key"}, 403)
        elif scheme.lower() == "bearer":
            try:
                claims = jwt.decode(
                    credential,
                    cfg.jwt_secret.get_secret_value(),
                    algorithms=[cfg.jwt_algorithm],
                    options={"require_exp": True, "require_sub": True},
                )
                if claims.get("type") == "access":
                    principal = {"username": claims["sub"], "role": UserRole(claims["role"])}
            except (JWTError, KeyError, ValueError):
                pass

        if principal is None:
            return JSONResponse(
                {"detail": "Valid access credentials required"}, 401,
                headers={"WWW-Authenticate": "Bearer"},
            )

        request.state.principal = principal
        request.state.user = principal["username"]
        return await call_next(request)
