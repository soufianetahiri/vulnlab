"""
Lab: OTP brute force - no rate limit or lockout on a 3-digit code.

Domain: Broken Authentication | OWASP A07:2021
Difficulty: Advanced

The step-up verification endpoint accepts unlimited guesses and never rotates or
locks the code, so the entire 3-digit space can be exhausted in seconds.
"""
from __future__ import annotations

import secrets

from fastapi import Body
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register


_FLAG = "FLAG{otp_without_rate_limit}"


class OtpBruteforceLab(Lab):
    meta = LabMeta(
        slug="otp-bruteforce",
        title="Three-digit OTP with unlimited guesses",
        domain="Broken Authentication",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "High-value transfers ask for a one-time code sent to the customer's "
            "phone. The verify endpoint counts failures but never blocks."
        ),
        objective=(
            "Recover the 3-digit code by brute force and complete verification."
        ),
        starting_point="POST /lab/otp-bruteforce/request then POST .../verify {code}",
        success_condition="A correct code is accepted after many wrong attempts.",
        explanation=(
            "A short numeric secret is only safe if guessing is expensive. With "
            "no per-session attempt limit, no lockout, no expiring counter and no "
            "backoff, 900 requests cover the whole space. Rate limiting must be "
            "enforced server-side (and ideally tied to the account/device), not "
            "by the UI."
        ),
        remediation=(
            "Use at least 6-8 random digits, expire codes quickly, allow a small "
            "number of attempts, lock or invalidate after failure, add per-user "
            "and per-IP rate limits, and log/alert on enumeration."
        ),
        references=[
            "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
            "https://portswigger.net/web-security/authentication/multi-factor",
        ],
        hints=[
            Hint(1, "How large is the key space for a 3-digit code?"),
            Hint(2, "Does a wrong guess change anything or slow you down?"),
            Hint(3, "Loop 100..999 against /verify; the console can do it."),
        ],
        owasp_categories=["A07:2021-Identification and Authentication Failures"],
        entrypoints=[
            "POST /lab/otp-bruteforce/request",
            "POST /lab/otp-bruteforce/verify",
        ],
    )

    def __init__(self) -> None:
        self._code: int | None = None
        super().__init__()

    def build(self) -> None:
        @self.router.post("/request")
        def request_code():
            self._code = secrets.randbelow(900) + 100
            return {"sent": True, "digits": 3, "attempts_allowed": "unlimited"}

        @self.router.post("/verify")
        def verify(payload: dict = Body(...)):
            if self._code is None:
                return JSONResponse(status_code=400, content={"error": "request a code first"})
            guess = str(payload.get("code", "")).strip()
            # --- VULNERABLE: unlimited attempts, no lockout/backoff ----------
            if guess == str(self._code):
                self.mark_solved()
                return {"ok": True, "flag": _FLAG}
            return JSONResponse(status_code=401, content={"ok": False, "error": "wrong code"})

        self.install_flag_submit(_FLAG)

    def teardown(self, db) -> None:
        self._code = None


register(OtpBruteforceLab)
