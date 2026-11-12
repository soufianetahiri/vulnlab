"""
Lab: Business logic + race condition - coupon redemption limit bypass.

Domain: Race Conditions / Business Logic | OWASP A04:2021 Insecure Design
Difficulty: Research (Level 4)

A single-use coupon enforces its per-user limit with a check-then-act pattern
and no locking. Concurrent requests pass the check before any of them writes,
so the coupon redeems many times (classic TOCTOU limit-overrun).
"""
from __future__ import annotations

import time

from fastapi import Body, Depends
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.auth import current_identity
from ..core.db import get_cursor

FLAG = "FLAG{logic_coupon_race_afa74c}"


class CouponRaceLab(Lab):
    meta = LabMeta(
        slug="logic-coupon-race",
        title="One-per-customer coupon that loses a race with itself",
        domain="Race Conditions",
        difficulty=Difficulty.RESEARCH,
        scenario=(
            "WELCOME10 is limited to one redemption per customer. The handler "
            "counts prior redemptions, then inserts a new one."
        ),
        objective=(
            "Redeem WELCOME10 more times than the per-user limit for a single "
            "account by exploiting the check-then-act window."
        ),
        starting_point="POST /lab/logic-coupon-race/redeem  {code} (Bearer token)",
        success_condition=(
            "redemption_count for your user exceeds the coupon's per_user_limit."
        ),
        explanation=(
            "The limit check and the insert are not atomic and hold no lock, so "
            "N parallel requests each read count=0 and each insert. There is a "
            "small artificial delay between read and write to widen the window, "
            "mirroring real I/O latency. Exploit with concurrent requests "
            "(Burp Turbo Intruder / `xargs -P` / asyncio)."
        ),
        remediation=(
            "Make it atomic: a unique constraint (code,user_id) + ON CONFLICT, "
            "`SELECT ... FOR UPDATE`, an atomic conditional UPDATE, or an "
            "idempotency key. Enforce invariants in the database, not in "
            "application read-modify-write logic."
        ),
        references=[
            "https://owasp.org/Top10/A04_2021-Insecure_Design/",
            "https://portswigger.net/web-security/race-conditions",
        ],
        hints=[
            Hint(1, "What does the endpoint do before it writes? Is it atomic?"),
            Hint(2, "Send many redemptions at the same instant, not in sequence."),
            Hint(3, "Burp's single-packet attack / Turbo Intruder, or a shell "
                    "loop with high concurrency, lands several inside the window."),
        ],
        owasp_categories=["A04:2021-Insecure Design"],
        entrypoints=["POST /lab/logic-coupon-race/redeem"],
    )

    def build(self) -> None:
        @self.router.post("/redeem")
        def redeem(payload: dict = Body(...), ident: dict = Depends(current_identity)):
            code = payload.get("code", "")
            uid = ident["uid"]
            with get_cursor() as cur:
                cur.execute("SELECT per_user_limit FROM coupons WHERE code=%s", (code,))
                coupon = cur.fetchone()
                if not coupon:
                    return JSONResponse(status_code=404, content={"error": "no such coupon"})

                # --- VULNERABLE: check-then-act, no lock, widened window ----
                cur.execute(
                    "SELECT count(*) AS n FROM coupon_redemptions WHERE code=%s AND user_id=%s",
                    (code, uid),
                )
                used = cur.fetchone()["n"]
                if used >= coupon["per_user_limit"]:
                    return JSONResponse(status_code=409, content={"error": "limit reached"})

                time.sleep(0.15)  # the TOCTOU window (simulated latency)

                cur.execute(
                    "INSERT INTO coupon_redemptions (code, user_id) VALUES (%s,%s)",
                    (code, uid),
                )

            # The write above is committed when the context manager exits. Read
            # the count back in a fresh transaction: inside the original one the
            # concurrent inserts were still uncommitted, so a same-transaction
            # count would always hide the overrun (and the race is the lesson).
            with get_cursor() as cur:
                cur.execute(
                    "SELECT count(*) AS n FROM coupon_redemptions WHERE code=%s AND user_id=%s",
                    (code, uid),
                )
                total = cur.fetchone()["n"]

            if total > coupon["per_user_limit"]:
                self.mark_solved()
            return {"redeemed": True, "redemption_count": total,
                    "limit": coupon["per_user_limit"]}

        self.install_flag_submit(FLAG)

    def teardown(self, db) -> None:
        with db.cursor() as cur:
            cur.execute("DELETE FROM coupon_redemptions")


register(CouponRaceLab)
