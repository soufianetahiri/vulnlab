"""
Platform login - issues a (correctly verified) JWT learners use as a Bearer
token for labs that need an authenticated identity (IDOR, coupon race, ...).
This login itself is NOT the vulnerable surface; the SQLi auth-bypass lives in
its own lab so each weakness stays isolated.
"""
from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException

from ..core.auth import issue_token, login_check

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login")
def login(payload: dict = Body(...)):
    row = login_check(payload.get("username", ""), payload.get("password", ""))
    if not row:
        raise HTTPException(401, "bad credentials")
    token = issue_token(row["username"], row["role"], row["id"], row["tenant_id"])
    return {
        "access_token": token,
        "token_type": "bearer",
        "identity": {"username": row["username"], "role": row["role"],
                     "uid": row["id"], "tenant": row["tenant_id"]},
    }
