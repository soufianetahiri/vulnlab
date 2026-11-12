"""
Lab: IDOR / BOLA - read any customer's order by id.

Domain: Access Control | OWASP A01:2021 Broken Access Control / API1:2023 BOLA
Difficulty: Intermediate -> Advanced (multi-tenant isolation failure)

The order-detail endpoint authenticates the caller but never checks that the
requested order belongs to them, nor that it belongs to their tenant.
"""
from __future__ import annotations

from fastapi import Depends, Path
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.auth import current_identity
from ..core.db import get_cursor

FLAG = "FLAG{idor_orders_7542d5}"


class IdorOrdersLab(Lab):
    meta = LabMeta(
        slug="idor-orders",
        title="Order details that skip the ownership check",
        domain="Access Control",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "The customer dashboard loads an order by its numeric id over the "
            "API. Carol belongs to a different tenant (contoso) than alice/bob "
            "(nimbus)."
        ),
        objective=(
            "As `alice`, read an order that belongs to another user, and then "
            "read one belonging to another tenant entirely."
        ),
        starting_point="GET /lab/idor-orders/orders/{order_id}  (Bearer token)",
        success_condition=(
            "alice's token successfully retrieves an order whose user_id is not "
            "alice's (horizontal), and one whose tenant differs from alice's "
            "(cross-tenant)."
        ),
        explanation=(
            "Authorization = authentication + an ownership decision. Here only "
            "authentication happens. Sequential/guessable ids make enumeration "
            "trivial (BOLA). The missing tenant scoping turns it into a "
            "multi-tenant isolation failure."
        ),
        remediation=(
            "Scope every object lookup to the caller: `WHERE id=%s AND "
            "user_id=%s` (or tenant_id). Prefer unguessable ids as defence in "
            "depth, never as the control itself. Centralise authz so it cannot "
            "be forgotten per-endpoint."
        ),
        references=[
            "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
            "https://portswigger.net/web-security/access-control/idor",
        ],
        hints=[
            Hint(1, "The id in the URL is a small integer. What if you change it?"),
            Hint(2, "Log in as alice, then request order ids you were not shown."),
            Hint(3, "Compare the tenant of the returned order to your own."),
        ],
        owasp_categories=["A01:2021-Broken Access Control", "API1:2023-BOLA"],
        entrypoints=["GET /lab/idor-orders/orders/{order_id}"],
    )

    def build(self) -> None:
        @self.router.get("/orders/{order_id}")
        def get_order(order_id: int = Path(...), ident: dict = Depends(current_identity)):
            # --- VULNERABLE: no ownership/tenant predicate on the lookup ----
            with get_cursor() as cur:
                cur.execute(
                    "SELECT o.id, o.user_id, o.total_cents, o.status, o.ship_to, "
                    "u.username, u.tenant_id "
                    "FROM orders o JOIN users u ON u.id = o.user_id "
                    "WHERE o.id = %s",
                    (order_id,),
                )
                row = cur.fetchone()
            if not row:
                return JSONResponse(status_code=404, content={"error": "no such order"})

            # Solve detection: caller received an order that is not theirs.
            if row["user_id"] != ident.get("uid"):
                self.mark_solved()
            if row["tenant_id"] != ident.get("tenant"):
                self.mark_solved()
            return row

        self.install_flag_submit(FLAG)

    def seed(self, db) -> None:
        with db.cursor() as cur:
            cur.execute("SELECT count(*) FROM orders")
            if cur.fetchone()[0] == 0:
                cur.execute(
                    "INSERT INTO orders (user_id, total_cents, status, ship_to) "
                    "SELECT id, 15998, 'paid', username || ' HQ' FROM users"
                )

    def teardown(self, db) -> None:
        # Orders are shared seed data; leave them. Reset simply re-marks unsolved.
        return None


register(IdorOrdersLab)
