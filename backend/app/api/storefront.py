"""
Read-only storefront API used by the NimbusMart UI.

These endpoints are intentionally *correct*: they only ever expose catalogue
data publicly and only the caller's own orders. The exploitable variants live
under /lab/<slug>/ so every weakness stays isolated and teachable.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends

from ..core.auth import current_identity
from ..core.db import get_cursor

router = APIRouter(prefix="/api/storefront", tags=["storefront"])


@router.get("/products")
def products():
    with get_cursor() as cur:
        cur.execute(
            "SELECT id, name, price_cents, stock FROM products ORDER BY id"
        )
        rows = cur.fetchall()
    return {"products": rows}


@router.get("/orders")
def my_orders(ident: dict = Depends(current_identity)):
    with get_cursor() as cur:
        cur.execute(
            "SELECT id, total_cents, status, ship_to, created_at "
            "FROM orders WHERE user_id = %s ORDER BY id",
            (ident["uid"],),
        )
        rows = cur.fetchall()
    return {"orders": rows}


@router.get("/me")
def me(ident: dict = Depends(current_identity)):
    return {"identity": ident}
