import secrets
import hashlib

def create_api_key():
    raw_key = "franky_" + secrets.token_urlsafe(32)

    hashed_key = hashlib.sha256(
        raw_key.encode()
    ).hexdigest()

    return raw_key, hashed_key

def hash_api_key(raw_key):
    return hashlib.sha256(
        raw_key.encode()
    ).hexdigest()
