"""
Lab: SQL injection - authentication bypass (and UNION data extraction).

Domain: SQL Injection | OWASP A03:2021 Injection
Difficulty: Intermediate -> Advanced

The login endpoint builds its query by string concatenation. A learner can
bypass authentication, and - with a little more work - pivot to UNION-based
extraction of the `mfa_secret` column that an "advanced" tier needs.
"""
from __future__ import annotations

from fastapi import Body
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.db import get_cursor

FLAG = "FLAG{sqli_login_bypass_05675a}"


class SqliLoginLab(Lab):
    meta = LabMeta(
        slug="sqli-login-bypass",
        title="Login that trusts the query string it builds",
        domain="SQL Injection",
        difficulty=Difficulty.INTERMEDIATE,
        scenario=(
            "NimbusMart's legacy storefront login was written years ago and "
            "never migrated to the ORM the rest of the app uses."
        ),
        objective=(
            "Authenticate as `admin` without knowing the password, then "
            "recover admin's TOTP seed (mfa_secret) from the same endpoint."
        ),
        starting_point="POST /lab/sqli-login-bypass/login  {username, password}",
        success_condition=(
            "A response where authenticated_as == 'admin' while the supplied "
            "password was not admin's real password (bypass), and separately a "
            "response that reflects a non-empty mfa_secret (extraction)."
        ),
        explanation=(
            "The handler interpolates username/password directly into the SQL "
            "string, so the parser treats attacker input as code. `' OR '1'='1` "
            "style payloads short-circuit the WHERE clause; a UNION SELECT with "
            "a matching column count lets you graft arbitrary columns onto the "
            "result set."
        ),
        remediation=(
            "Use parameterised queries / prepared statements (psycopg2 "
            "`cur.execute(sql, params)`), never string formatting. Enforce "
            "least-privilege DB roles and validate input types."
        ),
        references=[
            "https://owasp.org/Top10/A03_2021-Injection/",
            "https://portswigger.net/web-security/sql-injection",
        ],
        hints=[
            Hint(1, "What happens to the query if a value contains a quote?"),
            Hint(2, "Comment out the rest of the WHERE clause after your input."),
            Hint(3, "For extraction: how many columns does SELECT * return here? "
                    "Match it with UNION SELECT and place mfa_secret in a slot."),
        ],
        owasp_categories=["A03:2021-Injection"],
        entrypoints=["POST /lab/sqli-login-bypass/login"],
    )

    def build(self) -> None:
        @self.router.post("/login")
        def login(payload: dict = Body(...)):
            username = payload.get("username", "")
            password = payload.get("password", "")

            # --- VULNERABLE: raw string interpolation into SQL --------------
            query = (
                "SELECT id, username, role, mfa_secret FROM users "
                f"WHERE username = '{username}' AND password = '{password}'"
            )
            try:
                with get_cursor() as cur:
                    cur.execute(query)
                    row = cur.fetchone()
            except Exception as e:
                # Error-based SQLi: leak the DB error to the learner on purpose.
                return JSONResponse(
                    status_code=500,
                    content={"error": str(e), "query": query},
                )

            if not row:
                return JSONResponse(status_code=401, content={"authenticated": False})

            # Solve detection: bypass (admin without the real password) OR
            # extraction (mfa_secret surfaced for a non-matching credential).
            real_admin_pw = "S3cur3-Admin!"
            if row["username"] == "admin" and password != real_admin_pw:
                self.mark_solved()
            if row.get("mfa_secret"):
                self.mark_solved()

            return {
                "authenticated": True,
                "authenticated_as": row["username"],
                "role": row["role"],
                "mfa_secret": row.get("mfa_secret"),
            }

        self.install_flag_submit(FLAG)

    def seed(self, db) -> None:
        # Give admin an mfa_secret to make the extraction objective meaningful.
        with db.cursor() as cur:
            cur.execute(
                "UPDATE users SET mfa_secret = %s WHERE username = 'admin' "
                "AND (mfa_secret IS NULL OR mfa_secret = '')",
                ("JBSWY3DPEHPK3PXP",),
            )

    def teardown(self, db) -> None:
        with db.cursor() as cur:
            cur.execute("UPDATE users SET mfa_secret = NULL WHERE username = 'admin'")


register(SqliLoginLab)
