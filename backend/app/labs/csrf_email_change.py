"""
Lab: CSRF - email change with no anti-CSRF token.

Domain: CSRF | OWASP A01:2021 Broken Access Control
Difficulty: Intermediate

The account email form is authenticated with a cookie and accepts any
cross-site POST: there is no CSRF token, no Origin/Referer validation and no
SameSite protection that would stop a top-level form submission.
"""
from __future__ import annotations

from fastapi import Request
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.db import get_cursor

FLAG = "FLAG{csrf_email_change_fe905d}"

_COOKIE = "nm_csrf_session"


class CsrfEmailChangeLab(Lab):
    meta = LabMeta(
        slug="csrf-email-change",
        title="Email change with no anti-CSRF token",
        domain="CSRF",
        difficulty=Difficulty.INTERMEDIATE,
        scenario=(
            "The account page lets customers change their contact email. The "
            "handler trusts the session cookie and takes the new address from "
            "the request body."
        ),
        objective=(
            "Change the signed-in customer's email without ever loading the "
            "legitimate form or supplying a CSRF token."
        ),
        starting_point="GET /lab/csrf-email-change/login then POST .../change {email}",
        success_condition=(
            "The stored email changes through a POST that carries no CSRF token."
        ),
        explanation=(
            "Cookies are attached automatically to cross-site requests. If a "
            "state-changing endpoint has no unpredictable token tied to the "
            "session, an attacker's page can submit it on the victim's behalf. "
            "The consequence here is account takeover via password reset to the "
            "attacker's address."
        ),
        remediation=(
            "Use a per-session, unpredictable CSRF token on state-changing "
            "requests and verify it server-side; also check Origin/Referer and "
            "set cookies SameSite=Lax or Strict. Prefer same-site JSON APIs with "
            "a custom header, which browsers will not send cross-origin without "
            "CORS approval."
        ),
        references=[
            "https://owasp.org/www-community/attacks/csrf",
            "https://portswigger.net/web-security/csrf",
        ],
        hints=[
            Hint(1, "Which credential does the change endpoint rely on?"),
            Hint(2, "A form on another site can POST here with the victim's cookie."),
            Hint(3, "Log in, then POST email=attacker@evil.test without a token."),
        ],
        owasp_categories=["A01:2021-Broken Access Control"],
        entrypoints=[
            "GET /lab/csrf-email-change/login",
            "GET /lab/csrf-email-change/profile",
            "POST /lab/csrf-email-change/change",
        ],
    )

    def build(self) -> None:
        @self.router.get("/login")
        def login():
            # A deliberately weak session cookie: readable by JS and not
            # SameSite=Strict. There is no CSRF token anywhere.
            response = JSONResponse(content={"signed_in_as": "alice"})
            response.set_cookie(_COOKIE, "alice", httponly=False, samesite="lax")
            return response

        @self.router.get("/profile")
        def profile(request: Request):
            username = request.cookies.get(_COOKIE)
            if not username:
                return JSONResponse(status_code=401, content={"error": "sign in first"})
            with get_cursor() as cur:
                cur.execute("SELECT username, email FROM users WHERE username=%s", (username,))
                row = cur.fetchone()
            return row or JSONResponse(status_code=404, content={"error": "no such user"})

        @self.router.post("/change")
        async def change(request: Request):
            username = request.cookies.get(_COOKIE)
            if not username:
                return JSONResponse(status_code=401, content={"error": "sign in first"})

            ctype = request.headers.get("content-type", "")
            if "application/json" in ctype:
                payload = await request.json()
            else:
                payload = dict(await request.form())

            email = str(payload.get("email", "")).strip()
            if not email:
                return JSONResponse(status_code=400, content={"error": "email required"})

            # --- VULNERABLE: no CSRF token / Origin check -------------------
            with get_cursor() as cur:
                cur.execute("UPDATE users SET email=%s WHERE username=%s", (email, username))

            had_token = bool(
                request.headers.get("x-csrf-token") or payload.get("csrf_token")
            )
            if not had_token:
                self.mark_solved()
            return {"username": username, "email": email, "csrf_protected": had_token}

        self.install_flag_submit(FLAG)

    def seed(self, db) -> None:
        with db.cursor() as cur:
            cur.execute("UPDATE users SET email='alice@nimbusmart.test' WHERE username='alice'")

    def teardown(self, db) -> None:
        with db.cursor() as cur:
            cur.execute("UPDATE users SET email='alice@nimbusmart.test' WHERE username='alice'")


register(CsrfEmailChangeLab)
