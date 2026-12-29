import sqlite3
import psycopg
import hashlib
import secrets

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Depends, Request
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, EmailStr

from app.security.keys import create_api_key
from app.security.auth import verify_api_key
from app.security.jwt import (
    create_developer_access_token,
    verify_developer_access_token,
    revoke_token,
    bearer_scheme
)
from app.services.database import get_connection, save_developer

import os
from authlib.integrations.starlette_client import OAuth
from fastapi.responses import RedirectResponse


router = APIRouter(
    prefix="/api/v1/developers",
    tags=["Developers"]
)

oauth = OAuth()

oauth.register(
    name="google",
    client_id=os.getenv("GOOGLE_CLIENT_ID"),
    client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)

def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        310000
    ).hex()


class DeveloperRegister(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class DeveloperLogin(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class DeveloperPasswordSetup(BaseModel):
    password: str = Field(min_length=8, max_length=128)


class APIKeyCreate(BaseModel):
    label: str = Field(min_length=2, max_length=100)



@router.get("/auth/google")
async def google_login(request: Request):
    redirect_uri = os.getenv("GOOGLE_REDIRECT_URI")
    if not redirect_uri:
        raise HTTPException(status_code=500, detail="Google redirect URI is missing")

    return await oauth.google.authorize_redirect(request, redirect_uri)


@router.get("/auth/google/callback")
async def google_callback(request: Request):
    token = await oauth.google.authorize_access_token(request)
    userinfo = token.get("userinfo")

    if not userinfo:
        userinfo = await oauth.google.userinfo(token=token)

    google_id = userinfo.get("sub")
    email = userinfo.get("email")
    name = userinfo.get("name") or (email.split("@")[0] if email else None)

    if not google_id or not email or userinfo.get("email_verified") is not True:
        raise HTTPException(status_code=400, detail="Google email is not verified")

    email = email.strip().lower()

    with get_connection() as conn:
        linked = conn.execute("""
            SELECT developer_id
            FROM developer_social_accounts
            WHERE provider = ? AND provider_user_id = ?
        """, ("google", google_id)).fetchone()

    if linked:
        developer_id = linked["developer_id"]
    else:
        with get_connection() as conn:
            existing = conn.execute(
                "SELECT id FROM developers WHERE email = ?",
                (email,)
            ).fetchone()

        if existing:
            raise HTTPException(
                status_code=409,
                detail="This email already has an account. Log in with your password first."
            )

        placeholder = "oauth_placeholder:" + secrets.token_hex(32)

        try:
            developer_id = save_developer(
                name,
                email,
                placeholder,
                create_api_key=False
            )

            with get_connection() as conn:
                conn.execute("""
                    INSERT INTO developer_social_accounts
                    (developer_id, provider, provider_user_id, email, created_at)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    developer_id,
                    "google",
                    google_id,
                    email,
                    datetime.now(timezone.utc).isoformat()
                ))
        except (sqlite3.IntegrityError, psycopg.IntegrityError):
            raise HTTPException(
                status_code=409,
                detail="Account already exists. Please log in normally."
            )

    request.session["google_developer_id"] = developer_id
    return RedirectResponse(url="/dashboard?google=success")


@router.post("/auth/google/session")
async def google_session(request: Request):
    developer_id = request.session.pop("google_developer_id", None)

    if not developer_id:
        raise HTTPException(status_code=401, detail="Google login session not found")

    access_token = create_developer_access_token(developer_id)

    with get_connection() as conn:
        developer = conn.execute(
            "SELECT id, name, email FROM developers WHERE id = ?",
            (developer_id,)
        ).fetchone()

    if not developer:
        raise HTTPException(status_code=404, detail="Developer not found")

    return {
        "message": "Google login successful",
        "access_token": access_token,
        "token_type": "bearer",
        "developer": {
            "id": developer["id"],
            "name": developer["name"],
            "email": developer["email"]
        }
    }


@router.post("/register")
async def register_developer(data: DeveloperRegister):

    salt = secrets.token_hex(16)
    password_hash = hash_password(data.password, salt)
    api_key, hashed_key = create_api_key()

    try:
        developer_id = save_developer(
            data.name,
            str(data.email),
            hashed_key,
            password_hash,
            salt
        )
    except (sqlite3.IntegrityError, psycopg.IntegrityError):
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    return {
        "message": "Developer registered successfully",
        "developer_id": developer_id,
        "email": str(data.email),
        "api_key": api_key,
        "warning": "Save this API key securely. It will only be shown once."
    }


@router.post("/password/set")
async def set_legacy_password(
    data: DeveloperPasswordSetup,
    developer: dict = Depends(verify_api_key)
):
    salt = secrets.token_hex(16)
    password_hash = hash_password(data.password, salt)

    with get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE developers
            SET password_hash = ?, salt = ?
            WHERE id = ?
              AND password_hash IS NULL
            """,
            (password_hash, salt, developer["id"])
        )

    if cursor.rowcount == 0:
        raise HTTPException(
            status_code=409,
            detail="Password already set or developer not found"
        )

    return {
        "message": "Developer password set successfully"
    }


@router.post("/login")
async def login_developer(data: DeveloperLogin):

    with get_connection() as conn:
        developer = conn.execute(
            """
            SELECT id, name, email, password_hash, salt
            FROM developers
            WHERE email = ?
            """,
            (str(data.email),)
        ).fetchone()

    if developer is None or not developer["password_hash"] or not developer["salt"]:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password, or password setup required"
        )

    password_hash = hash_password(
        data.password,
        developer["salt"]
    )

    if not secrets.compare_digest(
        password_hash,
        developer["password_hash"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    access_token = create_developer_access_token(developer["id"])

    return {
        "message": "Developer login successful",
        "access_token": access_token,
        "token_type": "bearer",
        "developer": {
            "id": developer["id"],
            "name": developer["name"],
            "email": developer["email"]
        }
    }


@router.get("/profile")
async def developer_profile(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    developer_id = verify_developer_access_token(credentials)

    with get_connection() as conn:
        developer = conn.execute(
            """
            SELECT id, name, email, created_at
            FROM developers
            WHERE id = ?
            """,
            (developer_id,)
        ).fetchone()

    if developer is None:
        raise HTTPException(
            status_code=404,
            detail="Developer not found"
        )

    return {
        "message": "Developer profile retrieved successfully",
        "developer": dict(developer)
    }


@router.post("/logout")
async def logout_developer(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    verify_developer_access_token(credentials)
    revoke_token(credentials.credentials)

    return {
        "message": "Developer logout successful"
    }

@router.post("/keys")
async def create_developer_key(
    data: APIKeyCreate,
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    developer_id = verify_developer_access_token(credentials)

    api_key, key_hash = create_api_key()

    with get_connection() as conn:
        developer = conn.execute(
            "SELECT id FROM developers WHERE id = ?",
            (developer_id,)
        ).fetchone()

        if developer is None:
            raise HTTPException(
                status_code=404,
                detail="Developer not found"
            )

        cursor = conn.execute(
            """
            INSERT INTO api_keys
            (developer_id, key_hash, label, created_at)
            VALUES (?, ?, ?, ?)
            RETURNING id
            """,
            (
                developer_id,
                key_hash,
                data.label,
                datetime.now(timezone.utc).isoformat()
            )
        )

        key_id = cursor.fetchone()["id"]

    return {
        "message": "API key created successfully",
        "key_id": key_id,
        "label": data.label,
        "api_key": api_key,
        "warning": "Save this key securely. It will only be shown once."
    }

@router.get("/keys")
async def list_developer_keys(
    developer: dict = Depends(verify_api_key)
):
    with get_connection() as conn:
        keys = conn.execute(
            """
            SELECT id, label, created_at, revoked_at
            FROM api_keys
            WHERE developer_id = ?
            ORDER BY id DESC
            """,
            (developer["id"],)
        ).fetchall()

    return {
        "developer_id": developer["id"],
        "api_keys": [dict(key) for key in keys]
    }


@router.delete("/keys/{key_id}")
async def revoke_developer_key(
    key_id: int,
    developer: dict = Depends(verify_api_key)
):
    with get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE api_keys
            SET revoked_at = ?
            WHERE id = ?
              AND developer_id = ?
              AND revoked_at IS NULL
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                key_id,
                developer["id"]
            )
        )

        if cursor.rowcount == 0:
            raise HTTPException(
                status_code=404,
                detail="API key not found or already revoked"
            )

    return {
        "message": "API key revoked successfully",
        "key_id": key_id
    }
# =====================================
# DEVELOPER DASHBOARD API KEY MANAGEMENT
# =====================================

@router.post("/dashboard/keys")
async def dashboard_create_key(
    data: APIKeyCreate,
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    developer_id = verify_developer_access_token(credentials)

    api_key, key_hash = create_api_key()

    with get_connection() as conn:
        developer = conn.execute(
            "SELECT id FROM developers WHERE id = ?",
            (developer_id,)
        ).fetchone()

        if developer is None:
            raise HTTPException(
                status_code=404,
                detail="Developer not found"
            )

        cursor = conn.execute("""
            INSERT INTO api_keys
            (developer_id, key_hash, label, created_at)
            VALUES (?, ?, ?, ?)
            RETURNING id
        """, (
            developer_id,
            key_hash,
            data.label,
            datetime.now(timezone.utc).isoformat()
        ))

        key_id = cursor.fetchone()["id"]

    return {
        "message": "Dashboard API key created successfully",
        "key_id": key_id,
        "label": data.label,
        "api_key": api_key,
        "warning": "Save this API key securely. It will only be shown once."
    }


@router.get("/dashboard/keys")
async def dashboard_list_keys(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    developer_id = verify_developer_access_token(credentials)

    with get_connection() as conn:
        keys = conn.execute("""
            SELECT id, label, created_at, revoked_at
            FROM api_keys
            WHERE developer_id = ?
            ORDER BY id DESC
        """, (developer_id,)).fetchall()

    return {
        "developer_id": developer_id,
        "api_keys": [dict(key) for key in keys]
    }


@router.delete("/dashboard/keys/{key_id}")
async def dashboard_revoke_key(
    key_id: int,
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    developer_id = verify_developer_access_token(credentials)

    with get_connection() as conn:
        cursor = conn.execute("""
            UPDATE api_keys
            SET revoked_at = ?
            WHERE id = ?
              AND developer_id = ?
              AND revoked_at IS NULL
        """, (
            datetime.now(timezone.utc).isoformat(),
            key_id,
            developer_id
        ))

        if cursor.rowcount == 0:
            raise HTTPException(
                status_code=404,
                detail="API key not found or already revoked"
            )

    return {
        "message": "Dashboard API key revoked successfully",
        "key_id": key_id
    }
# =====================================
# DEVELOPER DASHBOARD API USAGE
# =====================================

@router.get("/dashboard/usage")
async def dashboard_api_usage(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    developer_id = verify_developer_access_token(credentials)

    with get_connection() as conn:
        total = conn.execute("""
            SELECT COUNT(*) AS total_requests
            FROM api_usage
            WHERE developer_id = ?
        """, (developer_id,)).fetchone()

        endpoints = conn.execute("""
            SELECT
                endpoint,
                method,
                COUNT(*) AS requests,
                MAX(created_at) AS last_used
            FROM api_usage
            WHERE developer_id = ?
            GROUP BY endpoint, method
            ORDER BY requests DESC
        """, (developer_id,)).fetchall()

        recent = conn.execute("""
            SELECT endpoint, method, status_code, created_at
            FROM api_usage
            WHERE developer_id = ?
            ORDER BY id DESC
            LIMIT 10
        """, (developer_id,)).fetchall()

    return {
        "developer_id": developer_id,
        "total_requests": total["total_requests"],
        "endpoints": [dict(row) for row in endpoints],
        "recent_requests": [dict(row) for row in recent]
    }
