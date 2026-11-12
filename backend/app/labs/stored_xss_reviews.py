"""
Lab: Stored XSS - product reviews.

Domain: XSS | OWASP A03:2021 Injection
Difficulty: Intermediate -> Advanced (filter-bypass tier)

Reviews are stored verbatim and rendered into an HTML page with no encoding.
A `/render` endpoint returns the page so the learner can confirm execution
context without a browser; a naive blocklist guards a second, harder endpoint.
"""
from __future__ import annotations

import html
import re

from fastapi import Body
from fastapi.responses import HTMLResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.db import get_cursor

FLAG = "FLAG{stored_xss_reviews_deca32}"


class StoredXssLab(Lab):
    meta = LabMeta(
        slug="stored-xss-reviews",
        title="Product reviews rendered without output encoding",
        domain="XSS",
        difficulty=Difficulty.INTERMEDIATE,
        scenario="Shoppers leave product reviews shown on the product page.",
        objective=(
            "Store a review that executes script when the product page renders. "
            "Then get a payload past the /review_filtered blocklist."
        ),
        starting_point="POST /lab/stored-xss-reviews/review  then  "
                       "GET /lab/stored-xss-reviews/render/{product_id}",
        success_condition="A stored review body reaches the rendered page in an "
                          "executable form (lab detects an un-encoded <script> "
                          "or event-handler sink).",
        explanation=(
            "Input is trusted on output. Because the review is concatenated "
            "into HTML without context-aware encoding, markup the user supplied "
            "becomes part of the DOM. Blocklists fail because HTML/JS offer many "
            "equivalent constructs (svg/onload, nested tags, encodings)."
        ),
        remediation=(
            "Context-aware output encoding at render time; a framework that "
            "auto-escapes; a strict CSP as defence in depth; sanitise with a "
            "vetted library (DOMPurify) rather than hand-rolled blocklists."
        ),
        references=[
            "https://owasp.org/www-community/attacks/xss/",
            "https://portswigger.net/web-security/cross-site-scripting/stored",
        ],
        hints=[
            Hint(1, "View the rendered page source. Is your text encoded?"),
            Hint(2, "The filtered endpoint strips `<script>`. What else runs JS?"),
            Hint(3, "Event handlers on other tags: `<svg onload=...>`, `<img "
                    "src=x onerror=...>`."),
        ],
        owasp_categories=["A03:2021-Injection"],
        entrypoints=[
            "POST /lab/stored-xss-reviews/review",
            "POST /lab/stored-xss-reviews/review_filtered",
            "GET /lab/stored-xss-reviews/render/{product_id}",
        ],
    )

    _SINK = re.compile(r"<script|on\w+\s*=|<svg|<img[^>]+onerror", re.I)

    def build(self) -> None:
        @self.router.post("/review")
        def review(payload: dict = Body(...)):
            pid = int(payload.get("product_id", 1))
            body = payload.get("body", "")
            author = payload.get("author", "anon")
            with get_cursor() as cur:
                cur.execute(
                    "INSERT INTO reviews (product_id, author, body) VALUES (%s,%s,%s)",
                    (pid, author, body),  # stored verbatim
                )
            return {"stored": True}

        @self.router.post("/review_filtered")
        def review_filtered(payload: dict = Body(...)):
            pid = int(payload.get("product_id", 1))
            body = payload.get("body", "")
            author = payload.get("author", "anon")
            # --- naive, bypassable blocklist (advanced tier) ----------------
            blocked = ["<script", "</script", "javascript:"]
            lowered = body.lower()
            if any(b in lowered for b in blocked):
                return {"stored": False, "reason": "blocked token"}
            with get_cursor() as cur:
                cur.execute(
                    "INSERT INTO reviews (product_id, author, body) VALUES (%s,%s,%s)",
                    (pid, author, body),
                )
            return {"stored": True}

        @self.router.get("/render/{product_id}", response_class=HTMLResponse)
        def render(product_id: int):
            with get_cursor() as cur:
                cur.execute(
                    "SELECT author, body FROM reviews WHERE product_id=%s ORDER BY id",
                    (product_id,),
                )
                rows = cur.fetchall()
            # --- VULNERABLE: author encoded, body is NOT ---------------------
            items = "\n".join(
                f"<li><b>{html.escape(r['author'])}</b>: {r['body']}</li>"
                for r in rows
            )
            if any(self._SINK.search(r["body"] or "") for r in rows):
                self.mark_solved()
            return f"<!doctype html><html><body><h1>Reviews</h1><ul>{items}</ul></body></html>"

        self.install_flag_submit(FLAG)

    def teardown(self, db) -> None:
        with db.cursor() as cur:
            cur.execute("DELETE FROM reviews")


register(StoredXssLab)
