from fastapi import Header, HTTPException, Request

from app.security.keys import hash_api_key
from app.services.database import get_connection


async def verify_api_key(
    request: Request,
    x_api_key: str = Header(...)
):
    if not x_api_key.startswith("franky_"):
        raise HTTPException(
            status_code=401,
            detail="Invalid API key"
        )

    key_hash = hash_api_key(x_api_key)

    with get_connection() as conn:
        developer = conn.execute(
            """
            SELECT
                d.id,
                d.name,
                d.email,
                k.id AS api_key_id,
                k.label
            FROM api_keys k
            JOIN developers d
                ON d.id = k.developer_id
            WHERE k.key_hash = ?
              AND k.revoked_at IS NULL
            """,
            (key_hash,)
        ).fetchone()

    if developer is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or revoked API key"
        )

    developer = dict(developer)

    request.state.developer_id = developer["id"]
    request.state.api_key_id = developer["api_key_id"]

    return developer
