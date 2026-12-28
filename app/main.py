import os
from starlette.middleware.sessions import SessionMiddleware

from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from app.routers.developers import router
from app.routers.users import router as users_router
from app.routers.protected import router as protected_router
from app.routers.supabase_auth import router as supabase_auth_router

from app.services.database import (
    init_db,
    cleanup_expired_tokens,get_connection,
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

@app.middleware("http")
async def api_usage_tracking(request: Request, call_next):
    response = await call_next(request)

    developer_id = getattr(request.state, "developer_id", None)
    api_key_id = getattr(request.state, "api_key_id", None)

    if developer_id is not None:
        try:
            with get_connection() as conn:
                conn.execute(
                    """
                    INSERT INTO api_usage (
                        developer_id,
                        api_key_id,
                        endpoint,
                        method,
                        status_code,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        developer_id,
                        api_key_id,
                        request.url.path,
                        request.method,
                        response.status_code,
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
        except Exception as e:
            print(f"API USAGE TRACKING ERROR: {e}")

    return response

app.include_router(router)
app.include_router(users_router)
app.include_router(protected_router)
app.include_router(supabase_auth_router)

app.mount("/khasi/static", StaticFiles(directory=Path(__file__).resolve().parent.parent / "khasi_hs" / "static"), name="khasi-static")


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
@app.get("/khasi", include_in_schema=False)
async def khasi_hs_home():
    khasi_file = (
        Path(__file__).resolve().parent.parent
        / "khasi_hs" / "static" / "index.html"
    )
    return FileResponse(khasi_file)

@app.get("/khasi/reels", include_in_schema=False)
async def khasi_reels():
    return FileResponse(
        Path(__file__).resolve().parent.parent
        / "khasi_hs" / "static" / "reels.html"
    )


@app.get("/khasi/upload", include_in_schema=False)
async def khasi_upload():
    return FileResponse(
        Path(__file__).resolve().parent.parent
        / "khasi_hs" / "static" / "upload.html"
    )


@app.get("/khasi/chat", include_in_schema=False)
async def khasi_chat():
    return FileResponse(
        Path(__file__).resolve().parent.parent
        / "khasi_hs" / "static" / "chat.html"
    )
@app.get("/khasi/login", include_in_schema=False)
async def khasi_login():
    return FileResponse(
        Path(__file__).resolve().parent.parent
        / "khasi_hs" / "static" / "login.html"
    )
