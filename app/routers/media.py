import os
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Request, UploadFile, File, Form, HTTPException

from app.routers.supabase_auth import COOKIE_NAME
from app.services.supabase_client import supabase
from app.services.database import get_connection

router = APIRouter(prefix="/api/v1/media", tags=["KHASI HS Media"])

BUCKET = "Khasi video"


def get_user(request: Request):
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Login required")

    try:
        result = supabase.auth.get_user(token)
        if not result.user:
            raise HTTPException(status_code=401, detail="Invalid login")
        return result.user, token
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid login")


async def upload_video(token: str, file: UploadFile, folder: str):
    if not file.content_type or not file.content_type.startswith("video/"):
        raise HTTPException(status_code=400, detail="Video file required")

    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Empty file")
    if len(data) > 500 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Maximum video size is 500 MB")

    ext = os.path.splitext(file.filename or "")[1].lower()
    if not ext or len(ext) > 10:
        ext = ".mp4"

    path = f"{folder}/{uuid.uuid4().hex}{ext}"
    url = os.getenv("SUPABASE_URL", "").rstrip("/")
    key = os.getenv("SUPABASE_KEY", "")

    if not url or not key:
        raise HTTPException(status_code=500, detail="Storage configuration missing")

    endpoint = (
        f"{url}/storage/v1/object/"
        f"{quote(BUCKET, safe='')}/{quote(path, safe='/')}"
    )

    headers = {
        "apikey": key,
        "Authorization": f"Bearer {token}",
        "Content-Type": file.content_type,
        "x-upsert": "false",
    }

    try:
        async with httpx.AsyncClient(timeout=180) as client:
            response = await client.post(endpoint, headers=headers, content=data)
        if response.status_code not in (200, 201):
            raise HTTPException(
                status_code=502,
                detail=f"Storage upload failed: {response.text[:500]}"
            )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=502, detail="Storage connection failed")

    public_url = (
        f"{url}/storage/v1/object/public/"
        f"{quote(BUCKET, safe='')}/{quote(path, safe='/')}"
    )
    return path, public_url


@router.post("/reels")
async def upload_reel(
    request: Request,
    title: str = Form(...),
    description: str = Form(""),
    file: UploadFile = File(...),
):
    user, token = get_user(request)
    path, video_url = await upload_video(token, file, "reels")

    reel_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()

    conn = get_connection()
    try:
        conn.execute(
            """INSERT INTO khasi_reels
            (id, title, description, storage_path, video_url, created_at, is_published)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (reel_id, title, description, path, video_url, created_at, 1),
        )
        conn.commit()
    finally:
        conn.close()

    return {"success": True, "id": reel_id, "video_url": video_url}


@router.post("/movies")
async def upload_movie(
    request: Request,
    title: str = Form(...),
    description: str = Form(""),
    category: str = Form(""),
    file: UploadFile = File(...),
):
    user, token = get_user(request)
    admin_email = os.getenv("KHASI_ADMIN_EMAIL", "").strip().lower()

    if not admin_email or (user.email or "").strip().lower() != admin_email:
        raise HTTPException(status_code=403, detail="Admin only")

    path, video_url = await upload_video(token, file, "movies")

    movie_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()

    conn = get_connection()
    try:
        conn.execute(
            """INSERT INTO khasi_movies
            (id, title, description, category, storage_path, video_url, thumbnail_url, created_at, is_published)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (movie_id, title, description, category, path, video_url, None, created_at, 1),
        )
        conn.commit()
    finally:
        conn.close()

    return {"success": True, "id": movie_id, "video_url": video_url}
