import os
from starlette.middleware.sessions import SessionMiddleware

from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, FileResponse
from pathlib import Path

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from app.routers.developers import router
from app.routers.users import router as users_router
from app.routers.protected import router as protected_router

from app.services.database import (
    init_db,
    cleanup_expired_tokens,
)

limiter = Limiter(key_func=get_remote_address)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()

    removed = cleanup_expired_tokens()

    print(
        f"FRANKY SECURITY: Removed {removed} expired tokens"
    )

    yield

    print("FRANKY API: Application shutdown complete")


app = FastAPI(
    title="FRANKY API ENTERPRISE",
    summary="Professional All-in-One Developer API Platform",
    description="""
# FRANKY API ENTERPRISE

Welcome to the official FRANKY API platform.

## Features

- User Authentication
- Developer API Management
- JWT Security
- API Key Authentication
- Rate Limiting
- Protected API Endpoints

Built for developers and businesses.
""",
    version="1.0.0",
    contact={
        "name": "FRANKY API Support",
    },
    license_info={
        "name": "Proprietary",
    },
    openapi_tags=[
        {"name": "Users", "description": "User authentication"},
        {"name": "Developers", "description": "Developer management"},
        {"name": "Protected", "description": "Protected API services"},
    ],
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

session_secret = os.getenv("FRANKY_SESSION_SECRET")
if not session_secret:
    raise RuntimeError("FRANKY_SESSION_SECRET is missing")

app.add_middleware(
    SessionMiddleware,
    secret_key=session_secret,
    same_site="lax",
    https_only=False,
)

app.state.limiter = limiter

app.state.limiter = limiter

app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler,
)

app.include_router(router)
app.include_router(users_router)
app.include_router(protected_router)


@app.get("/", tags=["Platform"])
@limiter.limit("60/minute")
async def home(request: Request):
    return {
        "name": "FRANKY API ENTERPRISE",
        "version": "1.0.0",
        "status": "online",
        "documentation": "/docs",
    }


@app.get("/health", tags=["Monitoring"])
@limiter.limit("60/minute")
async def health(request: Request):
    return {
        "status": "healthy",
        "platform": "FRANKY",
        "time": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/v1", tags=["Platform"])
@limiter.limit("30/minute")
async def api_info(request: Request):
    return {
        "platform": "FRANKY",
        "version": "1.0.0",
        "status": "online",
        "services": [
            "users",
            "videos",
            "movies",
            "shorts",
            "ai",
            "developers",
            "analytics",
        ],
    }

@app.get("/dashboard", include_in_schema=False)
async def developer_dashboard():
    dashboard_file = Path(__file__).resolve().parent.parent / "static" / "dashboard.html"
    return FileResponse(dashboard_file)
