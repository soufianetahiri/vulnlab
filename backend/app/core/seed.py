"""Shared business-app seed data used by many labs."""
from __future__ import annotations

import hashlib

import bcrypt

from .db import get_cursor


def _bcrypt(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=10)).decode()


def seed_shared() -> None:
    """Idempotently populate the common tables. Lab-specific rows live in labs."""
    with get_cursor(dict_rows=False) as cur:
        cur.execute("SELECT count(*) FROM users")
        if cur.fetchone()[0] == 0:
            users = [
                # username, password, email, role, tenant
                ("admin", "S3cur3-Admin!", "admin@nimbusmart.test", "admin", 1),
                ("alice", "password1", "alice@nimbusmart.test", "customer", 1),
                ("bob", "hunter2", "bob@nimbusmart.test", "customer", 1),
                ("carol", "qwerty", "carol@contoso.test", "customer", 2),
            ]
            for uname, pw, email, role, tenant in users:
                cur.execute(
                    """INSERT INTO users (username, password, legacy_md5, email, role, tenant_id)
                       VALUES (%s, %s, %s, %s, %s, %s)""",
                    (uname, _bcrypt(pw), hashlib.md5(pw.encode()).hexdigest(),
                     email, role, tenant),
                )

        cur.execute("SELECT count(*) FROM products")
        if cur.fetchone()[0] == 0:
            products = [
                ("Nimbus Wireless Earbuds", 7999),
                ("Nimbus Smart Scale", 4999),
                ("Nimbus 4K Webcam", 8999),
                ("Nimbus Mechanical Keyboard", 11999),
            ]
            cur.executemany(
                "INSERT INTO products (name, price_cents) VALUES (%s, %s)", products
            )

        cur.execute("SELECT count(*) FROM coupons")
        if cur.fetchone()[0] == 0:
            cur.execute(
                "INSERT INTO coupons (code, percent_off, per_user_limit) VALUES (%s,%s,%s)",
                ("WELCOME10", 10, 1),
            )
