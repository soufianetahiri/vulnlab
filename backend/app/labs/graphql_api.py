"""
Lab: GraphQL - introspection enabled + excessive data exposure + no authz.

Domain: API Testing (GraphQL) | OWASP API3:2023 / A01:2021
Difficulty: Advanced

The mobile app's GraphQL endpoint leaves introspection on in production, the
`User` type exposes sensitive fields (password hash, MFA seed), and the `users`
query has no authorization check - so any client can map the schema and then
read every account's secrets.
"""
from __future__ import annotations

from fastapi import Body
from fastapi.responses import JSONResponse
from graphql import build_schema, graphql_sync

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.db import get_cursor

FLAG = "FLAG{graphql_api_45e322}"

_SDL = """
type User {
  id: Int!
  username: String!
  email: String
  role: String
  passwordHash: String
  mfaSecret: String
}
type Query {
  me: User
  users: [User!]!
}
"""


class GraphqlApiLab(Lab):
    meta = LabMeta(
        slug="graphql-api",
        title="GraphQL endpoint that introspects and over-shares",
        domain="API Testing",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "The NimbusMart mobile backend speaks GraphQL. The schema was never "
            "locked down before launch."
        ),
        objective=(
            "Use introspection to discover the schema, then read another "
            "account's passwordHash / mfaSecret via the users query."
        ),
        starting_point="POST /lab/graphql-api/graphql  {query}",
        success_condition="A response that returns a passwordHash value, or an "
                          "introspection result exposing the schema.",
        explanation=(
            "Introspection (`__schema`) hands attackers the full type graph. "
            "Exposing credential material on a type (excessive data exposure) "
            "plus a `users` resolver with no authorization means object- and "
            "field-level access control are both missing."
        ),
        remediation=(
            "Disable introspection in production; never expose secret fields in "
            "the graph; enforce field- and object-level authorization in "
            "resolvers; add query depth/complexity limits and rate limiting."
        ),
        references=[
            "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
            "https://portswigger.net/web-security/graphql",
        ],
        hints=[
            Hint(1, "GraphQL servers can describe themselves. How?"),
            Hint(2, "Run an introspection query for __schema { types { name } }."),
            Hint(3, "Then: { users { username passwordHash mfaSecret } }"),
        ],
        owasp_categories=["API3:2023-Broken Object Property Level Authorization"],
        entrypoints=["POST /lab/graphql-api/graphql"],
    )

    def __init__(self) -> None:
        self._schema = build_schema(_SDL)
        super().__init__()

    def _root(self) -> dict:
        with get_cursor() as cur:
            cur.execute("SELECT id, username, email, role, password, mfa_secret FROM users ORDER BY id")
            rows = cur.fetchall()
        users = [
            {"id": r["id"], "username": r["username"], "email": r["email"],
             "role": r["role"], "passwordHash": r["password"],
             "mfaSecret": r["mfa_secret"]}
            for r in rows
        ]
        return {"me": users[0] if users else None, "users": users}

    def build(self) -> None:
        @self.router.post("/graphql")
        def graphql_endpoint(payload: dict = Body(...)):
            query = payload.get("query", "")
            # --- VULNERABLE: introspection on, secret fields, no authz ------
            result = graphql_sync(self._schema, query, root_value=self._root())
            out = {}
            if result.errors:
                out["errors"] = [str(e) for e in result.errors]
            if result.data is not None:
                out["data"] = result.data

            # solve: a passwordHash reached the client, or introspection ran
            dumped = str(out)
            if "passwordHash" in query and "passwordHash" in dumped and "bcrypt" not in dumped:
                # a hash value (not just the field name) came back
                if any(v for u in out.get("data", {}).get("users", []) or []
                       for v in [u.get("passwordHash")]):
                    self.mark_solved()
            if "__schema" in query and out.get("data"):
                self.mark_solved()
            return JSONResponse(content=out)

        self.install_flag_submit(FLAG)


register(GraphqlApiLab)
