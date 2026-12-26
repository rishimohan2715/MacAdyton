"""Password hashing, JWTs, the first account, and the token endpoint."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from config import (
    JWT_SECRET_PATH,
    JWT_TTL_SECONDS,
)
from db import (
    db_conn,
)

router = APIRouter()


class AuthError(Exception):
    pass


def _get_or_create_jwt_secret() -> bytes:
    if JWT_SECRET_PATH.exists():
        return JWT_SECRET_PATH.read_bytes()
    secret = secrets.token_bytes(32)
    JWT_SECRET_PATH.write_bytes(secret)
    try:
        JWT_SECRET_PATH.chmod(0o600)
    except OSError:
        pass
    return secret

JWT_SECRET = _get_or_create_jwt_secret()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return f"{salt.hex()}:{dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, hash_hex = stored.split(":")
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 200_000)
    return hmac.compare_digest(dk, bytes.fromhex(hash_hex))


def create_access_token(username: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    payload = {"sub": username, "iat": now, "exp": now + JWT_TTL_SECONDS}
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode()
    sig_b64 = _b64url_encode(hmac.new(JWT_SECRET, signing_input, hashlib.sha256).digest())
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def decode_access_token(token: str) -> str:
    parts = token.split(".")
    if len(parts) != 3:
        raise AuthError("malformed token")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode()
    expected_sig = hmac.new(JWT_SECRET, signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as e:  # noqa: BLE001
        raise AuthError("malformed signature") from e
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise AuthError("bad signature")
    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as e:  # noqa: BLE001
        raise AuthError("malformed payload") from e
    if payload.get("exp", 0) < time.time():
        raise AuthError("token expired")
    sub = payload.get("sub")
    if not isinstance(sub, str):
        raise AuthError("token missing subject")
    return sub

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/auth/token")


def get_current_user(token: str = Depends(oauth2_scheme)) -> str:
    try:
        return decode_access_token(token)
    except AuthError as e:
        raise HTTPException(
            status_code=401,
            detail=str(e),
            headers={"WWW-Authenticate": "Bearer"},
        ) from e


def ensure_admin_user() -> None:
    """Create the first account if there is none, printing the generated
    password once. Credentials live here rather than with the schema, so the
    database layer never needs to know how a password is hashed."""
    with db_conn() as conn:
        if conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]:
            return
        username = os.environ.get("SCANNER_ADMIN_USER", "admin")
        password = os.environ.get("SCANNER_ADMIN_PASSWORD")
        generated = password is None
        if generated:
            password = secrets.token_urlsafe(12)
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, hash_password(password)),
        )
        if generated:
            print("=" * 72, flush=True)
            print(f"Created initial admin user '{username}'.", flush=True)
            print(f"Generated password: {password}", flush=True)
            print("Save this now -- it will not be shown again.", flush=True)
            print("Set SCANNER_ADMIN_PASSWORD before first run to choose your own.", flush=True)
            print("=" * 72, flush=True)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


@router.post("/api/auth/token", response_model=TokenResponse)
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    with db_conn() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username=?", (form_data.username,)
        ).fetchone()
    if not row or not verify_password(form_data.password, row["password_hash"]):
        raise HTTPException(
            status_code=401,
            detail="incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return TokenResponse(access_token=create_access_token(row["username"]))
