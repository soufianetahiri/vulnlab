"""
Shared auth helpers for labs that need a logged-in identity.

NOTE: these helpers are deliberately simplified. Individual labs introduce
specific flaws (alg confusion, missing authz checks, etc.) on top of this base
so each lab isolates one teaching point.
"""
from __future__ import annotations

import jwt  # PyJWT

from fastapi import Header, HTTPException

from .config import settings
from .db import get_cursor


def issue_token(username: str, role: str, uid: int, tenant: int) -> str:
    payload = {"sub": username, "role": role, "uid": uid, "tenant": tenant}
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALG)


def current_identity(authorization: str = Header(default="")) -> dict:
    """
    Decode a bearer token with the server's configured algorithm. Labs that
    attack JWT handling override verification locally to showcase the flaw;
    this baseline validator is intentionally boring and correct.
    """
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        return jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALG])
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"invalid token: {e}")


def login_check(username: str, password: str) -> dict | None:
    """Correct, parameterised credential check (used by non-SQLi labs)."""
    import bcrypt

    with get_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE username = %s", (username,))
        row = cur.fetchone()
    if not row:
        return None
    if bcrypt.checkpw(password.encode(), row["password"].encode()):
        return row
    return None
