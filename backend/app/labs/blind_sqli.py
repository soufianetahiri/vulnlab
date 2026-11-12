"""
Lab: Boolean-based blind SQL injection.

Domain: SQL Injection | OWASP A03:2021
Difficulty: Expert

The username check returns only true/false and swallows errors. That is still a
full oracle: injecting a boolean predicate lets an attacker ask arbitrary yes/no
questions about other tables, one bit at a time, with no data ever echoed.
"""
from __future__ import annotations

from fastapi import Body, Query
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.db import get_cursor

FLAG = "FLAG{blind_oracle_extracted_bit_by_bit}"


class BlindSqliLab(Lab):
    meta = LabMeta(
        slug="blind-sqli-extraction",
        title="Blind SQL injection with a true/false oracle",
        domain="SQL Injection",
        difficulty=Difficulty.EXPERT,
        scenario=(
            "The signup form checks whether a username is already taken. It "
            "returns only {\"exists\": true|false} and hides database errors."
        ),
        objective=(
            "Use the boolean oracle to read the secret from the lab_secrets "
            "table, then submit the flag to prove extraction."
        ),
        starting_point="GET /lab/blind-sqli-extraction/check?username=alice",
        success_condition="POST .../submit with the exact flag stored in lab_secrets.",
        explanation=(
            "Even with output suppressed, an attacker can turn the query into a "
            "predicate and observe true/false. `' OR (SELECT substr(secret,1,1) "
            "FROM lab_secrets LIMIT 1)='F'--` answers one character at a time; "
            "automation recovers the whole value. Boolean-blind and time-blind "
            "injection are why parameterisation — not error hiding — is the fix."
        ),
        remediation=(
            "Use parameterised queries; apply least-privilege DB roles so the "
            "login path cannot read unrelated tables; return uniform responses "
            "and log anomalies. Do not rely on hiding errors as a defence."
        ),
        references=[
            "https://portswigger.net/web-security/sql-injection/blind",
            "https://owasp.org/Top10/A03_2021-Injection/",
        ],
        hints=[
            Hint(1, "The response only says whether a row matched. Can you make a row match conditionally?"),
            Hint(2, "The secret lives in lab_secrets.secret. Use a subquery in a boolean predicate."),
            Hint(3, "' OR (SELECT substr(secret,1,1) FROM lab_secrets LIMIT 1)='F'--"),
        ],
        owasp_categories=["A03:2021-Injection"],
        entrypoints=[
            "GET /lab/blind-sqli-extraction/check?username=",
            "POST /lab/blind-sqli-extraction/submit",
        ],
    )

    def build(self) -> None:
        @self.router.get("/check")
        def check(username: str = Query(default="alice")):
            # --- VULNERABLE: raw interpolation into SQL ---------------------
            query = f"SELECT 1 AS hit FROM users WHERE username = '{username}' LIMIT 1"
            try:
                with get_cursor() as cur:
                    cur.execute(query)
                    row = cur.fetchone()
            except Exception:
                # Generic failure — no error text leaks.
                return JSONResponse(status_code=400, content={"error": "invalid request"})
            return {"exists": bool(row)}

        @self.router.post("/submit")
        def submit(payload: dict = Body(...)):
            answer = str(payload.get("flag", "")).strip()
            if answer == FLAG:
                self.mark_solved()
                return {"correct": True, "flag": FLAG}
            return JSONResponse(status_code=400, content={"correct": False, "error": "not the flag"})

    def seed(self, db) -> None:
        """The flag is the row the oracle can read.

        The module grades POST /submit against FLAG, and its objective says "read the secret
        from lab_secrets, then submit the flag" - so the seeded secret *must* be the flag.
        A separate decoy row is deliberately not used: hint 3 reads ``LIMIT 1`` without an
        ORDER BY, and a second row would make which value is extracted depend on physical
        row order.
        """
        with db.cursor() as cur:
            cur.execute(
                "CREATE TABLE IF NOT EXISTS lab_secrets ("
                "id SERIAL PRIMARY KEY, secret TEXT NOT NULL)"
            )
            cur.execute("DELETE FROM lab_secrets")
            cur.execute("INSERT INTO lab_secrets (secret) VALUES (%s)", (FLAG,))

    def teardown(self, db) -> None:
        with db.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS lab_secrets")


register(BlindSqliLab)
