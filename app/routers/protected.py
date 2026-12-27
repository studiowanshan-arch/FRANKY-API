from fastapi import APIRouter, Depends
from app.security.auth import verify_api_key

router = APIRouter(
    prefix="/api/v1/protected",
    tags=["Protected"]
)


@router.get("/profile")
async def developer_profile(
    developer: dict = Depends(verify_api_key)
):
    return {
        "message": "API key verified successfully",
        "developer": developer
    }
