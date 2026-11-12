"""
Lab: Predictable password-reset token.

Domain: Authentication / Cryptographic Failures | OWASP A07:2021
Difficulty: Advanced

Reset tokens are just URL-safe base64 of "reset:<username>". They are not
random, not signed and not tied to any server-side state, so anyone who sees a
token for their own account can derive the token for any other account —
including admin.
"""
from __future__ import annotations

import base64

import bcrypt
from fastapi import Body
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.db import get_cursor


_FLAG = "FLAG{predictable_reset_token_is_account_takeover}"
_ADMIN_PASSWORD = "S3cur3-Admin!"


def _make_token(username: str) -> str:
    return base64.urlsafe_b64encode(f"reset:{username}".encode()).decode()


def _username_from_token(token: str) -> str | None:
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
    except Exception:
        return None
    if not raw.startswith("reset:"):
        return None
    return raw.split(":", 1)[1] or None


class WeakResetTokenLab(Lab):
    meta = LabMeta(
        slug="weak-reset-token",
        title="Password reset token you can compute yourself",
        domain="Authentication",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "Forgot-password emails contain a token. The generator encodes the "
            "username instead of using a random, stored, single-use value."
        ),
        objective=(
            "Take a reset token for your own account, derive admin's token, and "
            "reset admin's password."
        ),
        starting_point="POST /lab/weak-reset-token/request {username} then POST .../reset",
        success_condition=(
            "The reset endpoint accepts a token for admin that was never issued "
            "to the attacker."
        ),
        explanation=(
            "A reset token is a bearer credential; it must be unguessable and "
            "bound server-side to the account, an expiry and a single use. A "
            "deterministic encoding of the username has none of those properties, "
            "so one legitimate token reveals the construction and lets an attacker "
            "mint one for any account."
        ),
        remediation=(
            "Generate at least 128 bits of cryptographically secure randomness, "
            "store only a hash of the token with user id + expiry, invalidate it "
            "on use, and send it over a trusted channel. Never derive tokens from "
            "user attributes."
        ),
        references=[
            "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
            "https://portswigger.net/web-security/authentication/password-based",
        ],
        hints=[
            Hint(1, "Request a token for your own account and decode it."),
            Hint(2, "What is inside the base64? Is it random?"),
            Hint(3, "base64url(\"reset:admin\") is admin's reset token."),
        ],
        owasp_categories=["A07:2021-Identification and Authentication Failures"],
        entrypoints=[
            "POST /lab/weak-reset-token/request",
            "POST /lab/weak-reset-token/reset",
        ],
    )

    def build(self) -> None:
        @self.router.post("/request")
        def request_reset(payload: dict = Body(...)):
            username = str(payload.get("username", "alice"))
            # The lab shows the token as if it arrived in the account's mailbox.
            return {
                "message": f"reset email sent for {username}",
                "token": _make_token(username),
                "delivery": "mailbox (shown here for the lab)",
            }

        @self.router.post("/reset")
        def reset_password(payload: dict = Body(...)):
            username = str(payload.get("username", ""))
            token = str(payload.get("token", ""))
            new_password = str(payload.get("new_password", ""))

            token_user = _username_from_token(token)
            # --- VULNERABLE: token only encodes the username; no random state --
            if not token_user or token_user != username:
                return JSONResponse(status_code=400, content={"error": "invalid token"})
            if len(new_password) < 8:
                return JSONResponse(status_code=400, content={"error": "password too short"})

            hashed = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt(rounds=10)).decode()
            with get_cursor() as cur:
                cur.execute("UPDATE users SET password=%s WHERE username=%s", (hashed, username))
                cur.execute("SELECT id FROM users WHERE username=%s", (username,))
                if not cur.fetchone():
                    return JSONResponse(status_code=404, content={"error": "no such user"})

            if username == "admin":
                self.mark_solved()
                return {"reset": True, "username": username, "flag": _FLAG}
            return {"reset": True, "username": username}

        self.install_flag_submit(_FLAG)

    def teardown(self, db) -> None:
        hashed = bcrypt.hashpw(_ADMIN_PASSWORD.encode(), bcrypt.gensalt(rounds=10)).decode()
        with db.cursor() as cur:
            cur.execute("UPDATE users SET password=%s WHERE username='admin'", (hashed,))


register(WeakResetTokenLab)
