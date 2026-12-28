import sqlite3
import psycopg
import hashlib
import secrets

from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Depends
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, EmailStr

from app.services.database import get_connection
from app.security.jwt import (
    create_access_token,
    verify_access_token,
    revoke_token,
    bearer_scheme
)

router = APIRouter(
    prefix="/api/v1/users",
    tags=["Users"]
)


class UserRegister(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        310000
    ).hex()


@router.post("/register")
async def register_user(data: UserRegister):
    salt = secrets.token_hex(16)
    password_hash = hash_password(data.password, salt)

    try:
        with get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO users
                (name, email, password_hash, salt, created_at)
                VALUES (?, ?, ?, ?, ?)
                RETURNING id
                """,
                (
                    data.name,
                    str(data.email).lower(),
                    password_hash,
                    salt,
                    datetime.now(timezone.utc).isoformat()
                )
            )
            user_id = cursor.fetchone()["id"]

    except (sqlite3.IntegrityError, psycopg.IntegrityError):
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    return {
        "message": "User registered successfully",
        "user_id": user_id,
        "email": str(data.email).lower()
    }


@router.post("/login")
async def login_user(data: UserLogin):
    with get_connection() as conn:
        user = conn.execute(
            """
            SELECT id, name, email, password_hash, salt
            FROM users
            WHERE email = ?
            """,
            (str(data.email).lower(),)
        ).fetchone()

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    password_hash = hash_password(data.password, user["salt"])

    if not secrets.compare_digest(
        password_hash,
        user["password_hash"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    access_token = create_access_token(user["id"])

    return {
        "message": "Login successful",
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"]
        }
    }


@router.get("/profile")
async def user_profile(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    user_id = verify_access_token(credentials)

    with get_connection() as conn:
        user = conn.execute(
            """
            SELECT id, name, email
            FROM users
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()

    if user is None:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    return {
        "message": "User profile retrieved successfully",
        "user": dict(user)
    }


@router.post("/logout")
async def logout_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)
):
    verify_access_token(credentials)
    revoke_token(credentials.credentials)

    return {
        "message": "Logout successful"
    }
