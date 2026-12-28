from fastapi import APIRouter, HTTPException, Header
from pydantic import BaseModel, EmailStr, Field
from app.services.supabase_client import supabase

router = APIRouter(
    prefix="/api/v1/auth",
    tags=["Supabase Auth"]
)


class SignupRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    username: str = Field(min_length=3, max_length=30, pattern=r"^[a-zA-Z0-9_]+$")
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


@router.post("/signup")
async def signup(data: SignupRequest):
    try:
        result = supabase.auth.sign_up({
            "email": str(data.email).lower(),
            "password": data.password,
            "options": {
                "data": {
    "full_name": data.name,
    "username": data.username.lower()
          }

            }
        })

        if not result.user:
            raise HTTPException(
                status_code=400,
                detail="Signup failed"
            )

        return {
            "message": "Account created successfully",
            "user_id": str(result.user.id),
            "email": result.user.email,
            "email_confirmation_required": result.session is None
        }

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Unable to create account. Check email or try again."
        )


@router.post("/login")
async def login(data: LoginRequest):
    try:
        result = supabase.auth.sign_in_with_password({
            "email": str(data.email).lower(),
            "password": data.password
        })

        if not result.user or not result.session:
            raise HTTPException(
                status_code=401,
                detail="Invalid email or password"
            )

        return {
            "message": "Login successful",
            "access_token": result.session.access_token,
            "refresh_token": result.session.refresh_token,
            "token_type": "bearer",
            "user": {
                "id": str(result.user.id),
                "email": result.user.email,
                "name": result.user.user_metadata.get("full_name")
            }
        }

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )


@router.get("/me")
async def get_current_user(authorization: str = Header(...)):
    if not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Bearer token required"
        )

    token = authorization.split(" ", 1)[1]

    try:
        result = supabase.auth.get_user(token)

        if not result.user:
            raise HTTPException(
                status_code=401,
                detail="Invalid access token"
            )

        return {
            "user_id": str(result.user.id),
            "email": result.user.email,
            "name": result.user.user_metadata.get("full_name")
        }

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired access token"
        )
