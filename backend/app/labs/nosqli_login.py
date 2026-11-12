"""
Lab: NoSQL injection - operator injection in a document-store login.

Domain: NoSQL Injection | OWASP A03:2021 Injection
Difficulty: Advanced

The profile service keeps its session/login data in a document store and
matches credentials with a Mongo-style query. The handler passes the parsed
JSON straight into the matcher, so a value like `{"$ne": null}` turns an
equality check into "any document", and `$regex` enables blind extraction.

To stay dependency-free and fully self-contained, the lab ships a tiny but
faithful Mongo-semantics evaluator and an in-memory collection rather than a
real MongoDB; the *vulnerable behaviour* (untrusted operators reaching the
query) is identical to the real thing.
"""
from __future__ import annotations

import re

from fastapi import Body
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{nosqli_login_d2119c}"

# In-memory "collection" standing in for a users document store.
_USERS = [
    {"username": "admin", "password": "S3cur3-Admin!", "role": "admin"},
    {"username": "alice", "password": "password1", "role": "customer"},
    {"username": "bob", "password": "hunter2", "role": "customer"},
]


def _match_value(doc_val, cond) -> bool:
    """Evaluate one field condition with Mongo-ish operators."""
    if isinstance(cond, dict):
        for op, operand in cond.items():
            if op == "$ne":
                if doc_val == operand:
                    return False
            elif op == "$gt":
                if not (doc_val is not None and doc_val > operand):
                    return False
            elif op == "$in":
                if doc_val not in operand:
                    return False
            elif op == "$regex":
                if not re.search(operand, str(doc_val)):
                    return False
            else:
                return False
        return True
    return doc_val == cond


def _find_one(query: dict):
    for doc in _USERS:
        if all(_match_value(doc.get(k), v) for k, v in query.items()):
            return doc
    return None


class NoSqliLoginLab(Lab):
    meta = LabMeta(
        slug="nosqli-login",
        title="Document-store login that accepts query operators as input",
        domain="NoSQL Injection",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "NimbusMart's newer profile service stores users as documents and "
            "authenticates by matching a query object built from the request."
        ),
        objective=(
            "Log in as admin without the password, then use operator injection "
            "to extract admin's password one character at a time (blind)."
        ),
        starting_point="POST /lab/nosqli-login/login  (JSON body; values may be objects)",
        success_condition=(
            "A login response authenticated as admin where the submitted "
            "password was an operator object rather than the real password."
        ),
        explanation=(
            "When request JSON is used directly as the query, an attacker can "
            "substitute an operator document for a scalar. `{\"$ne\": null}` "
            "matches any value; `{\"$regex\": \"^S\"}` tests a prefix, which "
            "yields a blind oracle for character-by-character extraction."
        ),
        remediation=(
            "Coerce credential fields to strings before querying; reject values "
            "that are objects/arrays. Use a data layer that separates query "
            "structure from values, and validate types at the boundary."
        ),
        references=[
            "https://owasp.org/Top10/A03_2021-Injection/",
            "https://portswigger.net/web-security/nosql-injection",
        ],
        hints=[
            Hint(1, "What type does the login expect each field to be?"),
            Hint(2, "Send password as an object, not a string."),
            Hint(3, "Try {\"$ne\": null}; then {\"$regex\": \"^S\"} to leak a prefix."),
        ],
        owasp_categories=["A03:2021-Injection"],
        entrypoints=["POST /lab/nosqli-login/login"],
    )

    def build(self) -> None:
        @self.router.post("/login")
        def login(payload: dict = Body(...)):
            username = payload.get("username")
            password = payload.get("password")
            # --- VULNERABLE: raw request values become the query -----------
            query = {"username": username, "password": password}
            try:
                doc = _find_one(query)
            except Exception as e:
                return JSONResponse(status_code=500, content={"error": str(e)})
            if not doc:
                return JSONResponse(status_code=401, content={"authenticated": False})

            if doc["username"] == "admin" and not isinstance(password, str):
                self.mark_solved()
            return {"authenticated": True, "authenticated_as": doc["username"],
                    "role": doc["role"]}

        self.install_flag_submit(FLAG)


register(NoSqliLoginLab)
