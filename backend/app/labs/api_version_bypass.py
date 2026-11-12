"""
Lab: API version bypass - legacy v2 endpoint forgot authorization.

Domain: Broken Access Control | OWASP A01:2021 / API5:2023
Difficulty: Advanced

The public v1 API checks that the caller is an admin. A deprecated v2 route was
left mounted for an old mobile build and never received the same check, so the
same data is reachable without a token.
"""
from __future__ import annotations

from fastapi import Depends, Header
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.auth import current_identity
from ..core.db import get_cursor

FLAG = "FLAG{api_version_bypass_ba0b10}"


class ApiVersionBypassLab(Lab):
    meta = LabMeta(
        slug="api-version-bypass",
        title="Legacy API version skips the admin check",
        domain="Broken Access Control",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "NimbusMart still serves /v2 for an old mobile app. The current /v1 "
            "route requires an admin token; the deprecated one was never updated."
        ),
        objective=(
            "Read the customer list (including roles) through the legacy v2 route "
            "without an admin token."
        ),
        starting_point="GET /lab/api-version-bypass/v1/users (try v2)",
        success_condition="GET /v2/users returns user records without authorization.",
        explanation=(
            "Access control must be applied to every route that reaches the same "
            "data. Deprecated and internal API versions are a classic bypass: the "
            "edge protects /v1, developers assume /v2 is unused, and an attacker "
            "enumerates versions until one is missing the check. The same pattern "
            "applies to mobile-only endpoints and old hosts."
        ),
        remediation=(
            "Retire old versions at the gateway (return 410), enforce authz in a "
            "shared layer that every version uses, and test each version's "
            "authorization matrix. Keep an inventory of mounted routes."
        ),
        references=[
            "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",
            "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        ],
        hints=[
            Hint(1, "Only v1 is linked from the docs. What else might be mounted?"),
            Hint(2, "Try changing the version segment in the URL."),
            Hint(3, "GET /lab/api-version-bypass/v2/users with no Authorization header."),
        ],
        owasp_categories=["A01:2021-Broken Access Control", "API5:2023-Broken Function Level Authorization"],
        entrypoints=[
            "GET /lab/api-version-bypass/v1/users",
            "GET /lab/api-version-bypass/v2/users",
        ],
    )

    def _users(self):
        with get_cursor() as cur:
            cur.execute("SELECT id, username, email, role, tenant_id FROM users ORDER BY id")
            return cur.fetchall()

    def build(self) -> None:
        @self.router.get("/v1/users")
        def v1_users(
            authorization: str = Header(default=""),
            ident: dict = Depends(current_identity),
        ):
            if ident.get("role") != "admin":
                return JSONResponse(status_code=403, content={"error": "admin only"})
            return {"version": "v1", "users": self._users()}

        @self.router.get("/v2/users")
        def v2_users():
            # --- VULNERABLE: deprecated route, no authentication/authorization --
            self.mark_solved()
            return {"version": "v2 (deprecated)", "users": self._users()}

        self.install_flag_submit(FLAG)


register(ApiVersionBypassLab)
