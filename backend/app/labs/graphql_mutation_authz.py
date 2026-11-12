"""
Lab: GraphQL mutation missing authorization.

Domain: API Testing (GraphQL) | OWASP API5:2023 / A01:2021
Difficulty: Expert

The schema exposes a perfectly reasonable `updateRole` mutation. It has a field
resolver but no identity or role check, so any unauthenticated client can
promote an account to admin.
"""
from __future__ import annotations

from fastapi import Body
from fastapi.responses import JSONResponse
from graphql import build_schema, graphql_sync

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.db import get_cursor

FLAG = "FLAG{graphql_mutation_authz_d96519}"

_SDL = """
type User {
  id: Int!
  username: String!
  role: String!
}
type Query {
  users: [User!]!
}
type Mutation {
  updateRole(id: Int!, role: String!): User
}
"""


class GraphqlMutationAuthzLab(Lab):
    meta = LabMeta(
        slug="graphql-mutation-authz",
        title="GraphQL mutation that lets anyone grant admin",
        domain="API Testing",
        difficulty=Difficulty.EXPERT,
        scenario=(
            "The admin console uses a GraphQL mutation to change a customer's "
            "role. The resolver was written before the auth middleware existed."
        ),
        objective=(
            "Promote a customer account (for example alice, id 2) to role=admin "
            "through the GraphQL endpoint, with no authentication."
        ),
        starting_point="POST /lab/graphql-mutation-authz/graphql {query}",
        success_condition=(
            "The updateRole mutation returns an admin role for a customer and the "
            "role change is persisted."
        ),
        explanation=(
            "GraphQL exposes one endpoint and a schema of operations; HTTP-level "
            "authorization cannot infer which resolver is running. Every field, "
            "query and mutation needs its own authorization decision. A mutation "
            "is a state-changing function — omission here is equivalent to an "
            "unauthenticated admin API."
        ),
        remediation=(
            "Enforce authentication and role checks inside every resolver (or a "
            "central policy layer keyed by operation/field); deny by default; log "
            "privileged mutations; add tests that call each mutation without a "
            "token and expect denial."
        ),
        references=[
            "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",
            "https://portswigger.net/web-security/graphql",
        ],
        hints=[
            Hint(1, "Introspect the schema. Are there operations the UI never calls?"),
            Hint(2, "Look for mutations, not just queries."),
            Hint(3, 'mutation { updateRole(id: 2, role: "admin") { id username role } }'),
        ],
        owasp_categories=["A01:2021-Broken Access Control", "API5:2023-Broken Function Level Authorization"],
        entrypoints=["POST /lab/graphql-mutation-authz/graphql"],
    )

    def __init__(self) -> None:
        self._schema = build_schema(_SDL)
        super().__init__()

    def _root(self) -> dict:
        with get_cursor() as cur:
            cur.execute("SELECT id, username, role FROM users ORDER BY id")
            rows = cur.fetchall()
        users = [dict(r) for r in rows]

        def update_role(_info, id: int, role: str):
            # --- VULNERABLE: no identity, no role check -------------------
            with get_cursor() as cur:
                cur.execute(
                    "UPDATE users SET role=%s WHERE id=%s RETURNING id, username, role",
                    (role, id),
                )
                updated = cur.fetchone()
            if updated and updated["role"] == "admin":
                self.mark_solved()
            return dict(updated) if updated else None

        return {"users": users, "updateRole": update_role}

    def build(self) -> None:
        @self.router.post("/graphql")
        def graphql_endpoint(payload: dict = Body(...)):
            query = str(payload.get("query", ""))
            result = graphql_sync(self._schema, query, root_value=self._root())
            out: dict = {}
            if result.errors:
                out["errors"] = [str(e) for e in result.errors]
            if result.data is not None:
                out["data"] = result.data
            return JSONResponse(content=out)

        self.install_flag_submit(FLAG)

    def teardown(self, db) -> None:
        with db.cursor() as cur:
            cur.execute("UPDATE users SET role='admin' WHERE username='admin'")
            cur.execute("UPDATE users SET role='customer' WHERE username <> 'admin'")


register(GraphqlMutationAuthzLab)
