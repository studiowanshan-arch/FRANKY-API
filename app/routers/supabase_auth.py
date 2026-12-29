from fastapi import APIRouter, HTTPException, Header, Response, Request, Cookie
from pydantic import BaseModel, EmailStr, Field
from app.services.supabase_client import supabase

router = APIRouter(prefix="/api/v1/auth", tags=["Supabase Auth"])

COOKIE_NAME = "khasi_access_token"


class SignupRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    username: str = Field(
        min_length=3,
        max_length=30,
        pattern=r"^[a-zA-Z0-9_]+$"
    )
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
            raise HTTPException(status_code=400, detail="Signup failed")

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
async def login(data: LoginRequest, request: Request, response: Response):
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

        response.set_cookie(
            key=COOKIE_NAME,
            value=result.session.access_token,
            httponly=True,
            secure=request.url.scheme == "https",
            samesite="lax",
            max_age=int(getattr(result.session, "expires_in", 3600) or 3600),
            path="/"
        )

        return {
            "message": "Login successful",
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


@router.post("/logout")
async def logout(response: Response):
    response.delete_cookie(
        key=COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax"
    )
    return {"message": "Logged out successfully"}


@router.get("/me")
async def get_current_user(
    authorization: str | None = Header(default=None),
    cookie_token: str | None = Cookie(default=None, alias=COOKIE_NAME)
):
    token = cookie_token

    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1]

    if not token:
        raise HTTPException(status_code=401, detail="Login required")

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
