"""
Lab: JWT - algorithm confusion / `alg:none` acceptance.

Domain: JWT | OWASP A02/A07 | API2:2023 Broken Authentication
Difficulty: Expert

The protected endpoint re-implements JWT verification and - like a lot of
real-world hand-rolled middleware - trusts the `alg` field in the token header.
Supplying `alg: none` lets a learner forge an admin token with no signature.
"""
from __future__ import annotations

import base64
import json

from fastapi import Header
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register



def _b64url_decode(seg: str) -> bytes:
    pad = "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg + pad)


class JwtConfusionLab(Lab):
    meta = LabMeta(
        slug="jwt-alg-none",
        title="Token verifier that believes the header's alg claim",
        domain="JWT",
        difficulty=Difficulty.EXPERT,
        scenario=(
            "An internal admin API verifies its own JWTs with a helper written "
            "before the team standardised on a vetted library."
        ),
        objective="Reach GET /admin as role=admin by forging a token.",
        starting_point="GET /lab/jwt-alg-none/admin  (Authorization: Bearer <jwt>)",
        success_condition="The /admin endpoint returns the flag for a token whose "
                          "role is admin but which carries no valid signature.",
        explanation=(
            "The verifier reads `alg` from the attacker-controlled header. With "
            "`alg:none` it skips signature checking entirely, so any payload is "
            "accepted. The same class of bug includes RS256->HS256 confusion, "
            "where the RSA public key is used as an HMAC secret."
        ),
        remediation=(
            "Pin the accepted algorithm server-side; never derive it from the "
            "token. Reject `none`. Use a maintained library with an explicit "
            "allow-list: `jwt.decode(t, key, algorithms=['RS256'])`."
        ),
        references=[
            "https://portswigger.net/web-security/jwt",
            "https://owasp.org/www-project-web-security-testing-guide/",
        ],
        hints=[
            Hint(1, "Decode the header. Which field decides how it is verified?"),
            Hint(2, "What signature does an `alg:none` token require?"),
            Hint(3, "Craft header {\"alg\":\"none\"}, payload {\"role\":\"admin\"}, "
                    "empty signature segment (keep the trailing dot)."),
        ],
        owasp_categories=["A07:2021-Identification and Authentication Failures"],
        entrypoints=["GET /lab/jwt-alg-none/admin"],
    )

    FLAG = "FLAG{alg_none_is_not_authentication}"

    def build(self) -> None:
        @self.router.get("/admin")
        def admin(authorization: str = Header(default="")):
            if not authorization.lower().startswith("bearer "):
                return JSONResponse(status_code=401, content={"error": "no token"})
            token = authorization.split(" ", 1)[1].strip()
            try:
                header_b64, payload_b64, sig_b64 = token.split(".")
                header = json.loads(_b64url_decode(header_b64))
                payload = json.loads(_b64url_decode(payload_b64))
            except Exception as e:
                return JSONResponse(status_code=400, content={"error": f"malformed: {e}"})

            # --- VULNERABLE: honour the header-supplied algorithm -----------
            alg = header.get("alg", "none").lower()
            if alg == "none":
                verified = True  # <-- no signature required, attacker wins
            else:
                # (A correct HS256 path would live here; omitted so the lab
                # teaches the `none` bypass specifically.)
                verified = bool(sig_b64)

            if not verified:
                return JSONResponse(status_code=401, content={"error": "bad signature"})

            if payload.get("role") == "admin":
                if alg == "none":
                    self.mark_solved()
                return {"ok": True, "flag": self.FLAG, "payload": payload}
            return JSONResponse(status_code=403, content={"error": "not admin"})

        self.install_flag_submit(self.FLAG)


register(JwtConfusionLab)
