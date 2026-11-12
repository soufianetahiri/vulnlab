"""
Lab: Price manipulation - checkout trusts the client's unit price.

Domain: Business Logic | OWASP A04:2021 Insecure Design
Difficulty: Expert

The cart UI sends the unit price it displayed and the server calculates the
order total from that value. Nothing re-reads the catalogue price, so a tampered
request buys the product for a fraction of its price (or a negative quantity
produces a credit).
"""
from __future__ import annotations

import secrets

from fastapi import Body
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.db import get_cursor


_FLAG = "FLAG{client_side_price_is_not_a_price}"


class PriceManipulationLab(Lab):
    meta = LabMeta(
        slug="price-manipulation-checkout",
        title="Checkout that believes the price sent by the browser",
        domain="Business Logic",
        difficulty=Difficulty.EXPERT,
        scenario=(
            "The single-page cart posts product_id, quantity and unit_price_cents "
            "back to the checkout endpoint. The server multiplies whatever it gets."
        ),
        objective=(
            "Complete a checkout for a catalogue product while paying less than "
            "its real price (a negative total also counts)."
        ),
        starting_point="POST /lab/price-manipulation-checkout/checkout {product_id, quantity, unit_price_cents}",
        success_condition=(
            "An order is accepted whose total is below the server-side catalogue "
            "price for that quantity."
        ),
        explanation=(
            "Price is server-side state. Accepting it from the request lets the "
            "client redefine the business invariant. This is insecure design "
            "rather than injection: every value is well-formed and the code runs "
            "as written — it just trusts the wrong source of truth."
        ),
        remediation=(
            "Read the price from the catalogue inside the transaction; send only "
            "product ids and quantities; validate quantity and sign; recompute "
            "totals server-side and compare against the expected amount before "
            "capture. Log and reject mismatches."
        ),
        references=[
            "https://owasp.org/Top10/A04_2021-Insecure_Design/",
            "https://portswigger.net/web-security/logic-flaws",
        ],
        hints=[
            Hint(1, "Which fields in the checkout body does the server trust?"),
            Hint(2, "The real prices are in GET /lab/price-manipulation-checkout/cart."),
            Hint(3, "Send unit_price_cents: 1 (or a negative quantity)."),
        ],
        owasp_categories=["A04:2021-Insecure Design"],
        entrypoints=[
            "GET /lab/price-manipulation-checkout/cart",
            "POST /lab/price-manipulation-checkout/checkout",
        ],
    )

    def build(self) -> None:
        @self.router.get("/cart")
        def cart():
            with get_cursor() as cur:
                cur.execute("SELECT id, name, price_cents, stock FROM products ORDER BY id")
                products = cur.fetchall()
            return {"products": products, "note": "the UI sends unit_price_cents back at checkout"}

        @self.router.post("/checkout")
        def checkout(payload: dict = Body(...)):
            product_id = int(payload.get("product_id", 1))
            quantity = int(payload.get("quantity", 1))
            unit_price = int(payload.get("unit_price_cents", 0))

            with get_cursor() as cur:
                cur.execute("SELECT id, name, price_cents FROM products WHERE id=%s", (product_id,))
                product = cur.fetchone()
            if not product:
                return JSONResponse(status_code=404, content={"error": "no such product"})

            # --- VULNERABLE: total derived from client-supplied price --------
            total = quantity * unit_price
            expected = quantity * product["price_cents"]
            underpaid = quantity > 0 and total < expected
            if quantity <= 0 and total < 0:
                underpaid = True
            if underpaid:
                self.mark_solved()

            return {
                "order_id": "NM-" + secrets.token_hex(4).upper(),
                "product": product["name"],
                "quantity": quantity,
                "unit_price_cents": unit_price,
                "total_cents": total,
                "catalogue_total_cents": expected,
                "underpaid": underpaid,
                "flag": _FLAG if underpaid else None,
            }

        self.install_flag_submit(_FLAG)


register(PriceManipulationLab)
