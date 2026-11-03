"""
Thin psycopg2 connection helper.

Labs that demonstrate SQL injection need to issue *raw* string-built queries -
that is the vulnerability under study - so we expose a plain cursor rather than
hiding everything behind an ORM. Non-injection labs should still use
parameterised queries (`cur.execute(sql, params)`) so that a single lab teaches
exactly one weakness and nothing leaks by accident.
"""
from __future__ import annotations

import contextlib
from typing import Iterator

import psycopg2
import psycopg2.extras

from .config import settings


@contextlib.contextmanager
def get_conn() -> Iterator["psycopg2.extensions.connection"]:
    conn = psycopg2.connect(settings.DATABASE_URL)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextlib.contextmanager
def get_cursor(dict_rows: bool = True) -> Iterator["psycopg2.extensions.cursor"]:
    with get_conn() as conn:
        factory = psycopg2.extras.RealDictCursor if dict_rows else None
        cur = conn.cursor(cursor_factory=factory)
        try:
            yield cur
        finally:
            cur.close()


def init_schema() -> None:
    """Create the shared business-app tables used across labs."""
    with get_cursor(dict_rows=False) as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id          SERIAL PRIMARY KEY,
                username    TEXT UNIQUE NOT NULL,
                -- weak storage is demonstrated in dedicated labs; here we keep
                -- a bcrypt hash column plus a legacy md5 column some labs use.
                password    TEXT NOT NULL,
                legacy_md5  TEXT,
                email       TEXT,
                role        TEXT NOT NULL DEFAULT 'customer',
                tenant_id   INTEGER NOT NULL DEFAULT 1,
                mfa_secret  TEXT,
                created_at  TIMESTAMPTZ DEFAULT now()
            );
            CREATE TABLE IF NOT EXISTS orders (
                id          SERIAL PRIMARY KEY,
                user_id     INTEGER NOT NULL REFERENCES users(id),
                total_cents INTEGER NOT NULL DEFAULT 0,
                status      TEXT NOT NULL DEFAULT 'pending',
                ship_to     TEXT,
                created_at  TIMESTAMPTZ DEFAULT now()
            );
            CREATE TABLE IF NOT EXISTS products (
                id          SERIAL PRIMARY KEY,
                name        TEXT NOT NULL,
                price_cents INTEGER NOT NULL,
                stock       INTEGER NOT NULL DEFAULT 100
            );
            CREATE TABLE IF NOT EXISTS reviews (
                id          SERIAL PRIMARY KEY,
                product_id  INTEGER NOT NULL REFERENCES products(id),
                author      TEXT,
                body        TEXT NOT NULL,         -- stored unsanitised (XSS lab)
                created_at  TIMESTAMPTZ DEFAULT now()
            );
            CREATE TABLE IF NOT EXISTS coupons (
                code        TEXT PRIMARY KEY,
                percent_off INTEGER NOT NULL,
                per_user_limit INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS coupon_redemptions (
                id          SERIAL PRIMARY KEY,
                code        TEXT NOT NULL,
                user_id     INTEGER NOT NULL,
                created_at  TIMESTAMPTZ DEFAULT now()
            );
            """
        )
