import os
import jwt
import secrets
import hashlib

from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.services.database import get_connection

load_dotenv()

SECRET_KEY = os.getenv("FRANKY_JWT_SECRET")
ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "30"))

if not SECRET_KEY:
    raise RuntimeError("FRANKY_JWT_SECRET is missing")

if EXPIRE_MINUTES <= 0:
    raise RuntimeError("JWT_EXPIRE_MINUTES must be positive")

bearer_scheme = HTTPBearer()


def create_token(subject_id: int, token_type: str) -> str:
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(subject_id),
        "jti": secrets.token_urlsafe(32),
        "typ": token_type,
        "iat": now,
        "exp": now + timedelta(minutes=EXPIRE_MINUTES),
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


def create_access_token(user_id: int) -> str:
    return create_token(user_id, "user")


def create_developer_access_token(developer_id: int) -> str:
    return create_token(developer_id, "developer")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def revoke_token(token: str):
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        if not payload.get("sub") or not payload.get("jti"):
            raise HTTPException(
                status_code=401,
                detail="Invalid access token"
            )

        expires_at = datetime.fromtimestamp(
            payload["exp"],
            timezone.utc
        ).isoformat()

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired access token"
        )

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO revoked_tokens
            (token_hash, expires_at)
            VALUES (?, ?)
            ON CONFLICT (token_hash) DO NOTHING
            """,
            (token_hash(token), expires_at)
        )


def verify_token(credentials, expected_type: str):
    token = credentials.credentials

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        if payload.get("typ") != expected_type:
            raise HTTPException(
                status_code=401,
                detail="Invalid token type"
            )

        subject_id = int(payload["sub"])

        if subject_id <= 0 or not payload.get("jti"):
            raise ValueError("Invalid token")

        with get_connection() as conn:
            revoked = conn.execute(
                """
                SELECT 1 FROM revoked_tokens
                WHERE token_hash = ?
                """,
                (token_hash(token),)
            ).fetchone()

        if revoked:
            raise HTTPException(
                status_code=401,
                detail="Access token has been revoked"
            )

        return subject_id

    except HTTPException:
        raise
    except (
        jwt.InvalidTokenError,
        ValueError,
        TypeError,
        KeyError
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired access token"
        )


def verify_access_token(credentials):
    return verify_token(credentials, "user")


def verify_developer_access_token(credentials):
    return verify_token(credentials, "developer")
