"""
Lab: JWT with a weak, guessable HMAC secret.

Domain: JWT | OWASP A02:2021 / A07:2021
Difficulty: Advanced

Unlike the `alg:none` lab, this verifier is strict about the algorithm but the
HS256 signing key is a dictionary word. A sample customer token plus a small
wordlist is enough to recover the key and mint an admin token.
"""
from __future__ import annotations

import jwt
from fastapi import Body, Header
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.config import settings


_FLAG = "FLAG{weak_jwt_secret_cracked}"


class JwtWeakSecretLab(Lab):
    meta = LabMeta(
        slug="jwt-weak-secret",
        title="JWT signed with a dictionary-word secret",
        domain="JWT",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "The mobile API issues HS256 tokens. The signing key was set during a "
            "hackathon and never rotated."
        ),
        objective=(
            "Recover the HS256 secret from a sample token (or a wordlist) and "
            "forge a token with role=admin."
        ),
        starting_point="POST /lab/jwt-weak-secret/token {username} then GET .../admin",
        success_condition=(
            "The admin endpoint accepts a token you signed yourself with role=admin."
        ),
        explanation=(
            "HMAC verification uses a shared secret. If that secret is a common "
            "word or a leaked default, an attacker who holds any valid token can "
            "test candidates offline by recomputing the signature — no server "
            "round-trips, no lockout. Once it matches, arbitrary claims can be "
            "signed. Long random secrets and rotation are what make HS256 safe."
        ),
        remediation=(
            "Use a long, random, high-entropy secret stored in a secret manager; "
            "rotate it; prefer asymmetric signing where the verifier need not "
            "hold the signing key; never ship a default JWT secret."
        ),
        references=[
            "https://portswigger.net/web-security/jwt",
            "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
        ],
        hints=[
            Hint(1, "Get a valid token; what algorithm and key does it use?"),
            Hint(2, "HS256 signatures can be tested offline against a wordlist."),
            Hint(3, "The secret is the platform default: night-owl."),
        ],
        owasp_categories=[
            "A02:2021-Cryptographic Failures",
            "A07:2021-Identification and Authentication Failures",
        ],
        entrypoints=[
            "POST /lab/jwt-weak-secret/token",
            "GET /lab/jwt-weak-secret/admin",
        ],
    )

    def build(self) -> None:
        @self.router.post("/token")
        def sample_token(payload: dict = Body(default={})):
            username = str(payload.get("username", "alice"))
            token = jwt.encode(
                {"sub": username, "role": "customer"},
                settings.JWT_SECRET,
                algorithm="HS256",
            )
            return {"token": token, "algorithm": "HS256", "note": "a normal customer token"}

        @self.router.get("/admin")
        def admin(authorization: str = Header(default="")):
            if not authorization.lower().startswith("bearer "):
                return JSONResponse(status_code=401, content={"error": "no token"})
            token = authorization.split(" ", 1)[1].strip()
            try:
                claims = jwt.decode(token, settings.JWT_SECRET, algorithms=["HS256"])
            except jwt.PyJWTError as exc:
                return JSONResponse(status_code=401, content={"error": f"invalid token: {exc}"})

            if claims.get("role") == "admin":
                self.mark_solved()
                return {"ok": True, "flag": _FLAG, "claims": claims}
            return JSONResponse(status_code=403, content={"error": "not admin", "claims": claims})

        self.install_flag_submit(_FLAG)


register(JwtWeakSecretLab)
