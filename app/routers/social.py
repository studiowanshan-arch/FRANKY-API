from fastapi import APIRouter, HTTPException, Request, Cookie, Header
from pydantic import BaseModel, Field
from uuid import UUID

from supabase import create_client
from app.services.supabase_client import supabase, url, key
from app.routers.supabase_auth import COOKIE_NAME

router = APIRouter(prefix="/api/v1/social", tags=["Social"])


class FriendRequestBody(BaseModel):
    receiver_id: UUID


class FriendRequestAction(BaseModel):
    request_id: UUID


class MessageBody(BaseModel):
    receiver_id: UUID
    message: str = Field(min_length=1, max_length=5000)


def get_user_client(token: str):
    try:
        result = supabase.auth.get_user(token)
        if not result.user:
            raise HTTPException(status_code=401, detail="Login required")

        user_client = create_client(url, key)
        user_client.postgrest.auth(token)
        return user_client, str(result.user.id)

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired login")


def get_token(
    cookie_token: str | None,
    authorization: str | None
):
    if authorization and authorization.startswith("Bearer "):
        return authorization.split(" ", 1)[1]
    return cookie_token


@router.post("/friends/request")
def send_friend_request(
    data: FriendRequestBody,
    cookie_token: str | None = Cookie(default=None, alias=COOKIE_NAME),
    authorization: str | None = Header(default=None)
):
    token = get_token(cookie_token, authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Login required")

    db, user_id = get_user_client(token)
    receiver_id = str(data.receiver_id)

    if receiver_id == user_id:
        raise HTTPException(status_code=400, detail="You cannot add yourself")

    try:
        result = db.table("friend_requests").insert({
            "sender_id": user_id,
            "receiver_id": receiver_id,
            "status": "pending"
        }).execute()
        return {"message": "Friend request sent", "request": result.data}

    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Could not send request. It may already exist."
        )


@router.get("/friends/requests")
def list_friend_requests(
    cookie_token: str | None = Cookie(default=None, alias=COOKIE_NAME),
    authorization: str | None = Header(default=None)
):
    token = get_token(cookie_token, authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Login required")

    db, user_id = get_user_client(token)

    try:
        incoming = (
            db.table("friend_requests")
            .select("*")
            .eq("receiver_id", user_id)
            .eq("status", "pending")
            .execute()
        )
        outgoing = (
            db.table("friend_requests")
            .select("*")
            .eq("sender_id", user_id)
            .eq("status", "pending")
            .execute()
        )
        return {
            "incoming": incoming.data,
            "outgoing": outgoing.data
        }
    except Exception:
        raise HTTPException(status_code=400, detail="Could not load requests")


@router.post("/friends/accept")
def accept_friend_request(
    data: FriendRequestAction,
    cookie_token: str | None = Cookie(default=None, alias=COOKIE_NAME),
    authorization: str | None = Header(default=None)
):
    token = get_token(cookie_token, authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Login required")

    db, user_id = get_user_client(token)

    try:
        result = (
            db.table("friend_requests")
            .update({"status": "accepted"})
            .eq("id", str(data.request_id))
            .eq("receiver_id", user_id)
            .eq("status", "pending")
            .execute()
        )
        if not result.data:
            raise HTTPException(status_code=404, detail="Request not found")
        return {"message": "Friend request accepted"}

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Could not accept request")


@router.post("/friends/reject")
def reject_friend_request(
    data: FriendRequestAction,
    cookie_token: str | None = Cookie(default=None, alias=COOKIE_NAME),
    authorization: str | None = Header(default=None)
):
    token = get_token(cookie_token, authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Login required")

    db, user_id = get_user_client(token)

    try:
        result = (
            db.table("friend_requests")
            .update({"status": "rejected"})
            .eq("id", str(data.request_id))
            .eq("receiver_id", user_id)
            .eq("status", "pending")
            .execute()
        )
        if not result.data:
            raise HTTPException(status_code=404, detail="Request not found")
        return {"message": "Friend request rejected"}

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Could not reject request")


@router.get("/friends")
def list_friends(
    cookie_token: str | None = Cookie(default=None, alias=COOKIE_NAME),
    authorization: str | None = Header(default=None)
):
    token = get_token(cookie_token, authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Login required")

    db, user_id = get_user_client(token)

    try:
        result = (
            db.table("friend_requests")
            .select("*")
            .eq("status", "accepted")
            .or_(f"sender_id.eq.{user_id},receiver_id.eq.{user_id}")
            .execute()
        )
        return {"friends": result.data}
    except Exception:
        raise HTTPException(status_code=400, detail="Could not load friends")


@router.post("/messages")
def send_message(
    data: MessageBody,
    cookie_token: str | None = Cookie(default=None, alias=COOKIE_NAME),
    authorization: str | None = Header(default=None)
):
    token = get_token(cookie_token, authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Login required")

    db, user_id = get_user_client(token)
    receiver_id = str(data.receiver_id)

    if receiver_id == user_id:
        raise HTTPException(status_code=400, detail="Cannot message yourself")

    try:
        friendship = (
            db.table("friend_requests")
            .select("id")
            .eq("status", "accepted")
            .or_(
                f"and(sender_id.eq.{user_id},receiver_id.eq.{receiver_id}),"
                f"and(sender_id.eq.{receiver_id},receiver_id.eq.{user_id})"
            )
            .execute()
        )

        if not friendship.data:
            raise HTTPException(
                status_code=403,
                detail="You can message only accepted friends"
            )

        result = db.table("messages").insert({
            "sender_id": user_id,
            "receiver_id": receiver_id,
            "message": data.message
        }).execute()

        return {"message": "Message sent", "data": result.data}

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Could not send message")


@router.get("/messages/{friend_id}")
def get_messages(
    friend_id: UUID,
    cookie_token: str | None = Cookie(default=None, alias=COOKIE_NAME),
    authorization: str | None = Header(default=None)
):
    token = get_token(cookie_token, authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Login required")

    db, user_id = get_user_client(token)
    other_id = str(friend_id)

    try:
        result = (
            db.table("messages")
            .select("*")
            .or_(
                f"and(sender_id.eq.{user_id},receiver_id.eq.{other_id}),"
                f"and(sender_id.eq.{other_id},receiver_id.eq.{user_id})"
            )
            .order("created_at")
            .limit(200)
            .execute()
        )
        return {"messages": result.data}

    except Exception:
        raise HTTPException(status_code=400, detail="Could not load messages")
