"""
Lab: CORS misconfiguration - origin reflection with credentials.

Domain: CORS | OWASP A05:2021 Security Misconfiguration
Difficulty: Intermediate -> Advanced

An account endpoint reflects whatever Origin the request carries into
Access-Control-Allow-Origin and sets Allow-Credentials: true. Any malicious
site can therefore read the authenticated response from a victim's browser.
"""
from __future__ import annotations

from fastapi import Header, Request
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{cors_origin_reflection_080269}"

_TRUSTED = {"https://nimbusmart.test", "http://127.0.0.1:8080", "http://localhost:8080"}


class CorsMisconfigLab(Lab):
    meta = LabMeta(
        slug="cors-origin-reflection",
        title="Account API that reflects any Origin with credentials",
        domain="CORS",
        difficulty=Difficulty.INTERMEDIATE,
        scenario=(
            "A single-page app reads account details via XHR. To 'make CORS "
            "work', a developer reflected the request Origin back."
        ),
        objective=(
            "Show that an arbitrary attacker origin is granted credentialed "
            "cross-origin read access to the account endpoint."
        ),
        starting_point="GET /lab/cors-origin-reflection/account  (set an Origin header)",
        success_condition=(
            "The response echoes an untrusted Origin in "
            "Access-Control-Allow-Origin together with "
            "Access-Control-Allow-Credentials: true."
        ),
        explanation=(
            "Reflecting Origin + allowing credentials tells the browser that "
            "ANY site may make authenticated cross-origin requests and read the "
            "responses. A malicious page can exfiltrate the victim's account "
            "data. The null origin and sloppy suffix/substring checks are "
            "common variants."
        ),
        remediation=(
            "Match Origin against a strict allow-list and echo only matches; "
            "never combine a wildcard/reflection with credentials; avoid "
            "substring matching; return no CORS headers for unknown origins."
        ),
        references=[
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
            "https://portswigger.net/web-security/cors",
        ],
        hints=[
            Hint(1, "Send a request with Origin: https://evil.example."),
            Hint(2, "Inspect Access-Control-Allow-Origin in the response."),
            Hint(3, "Note Allow-Credentials:true alongside the reflected origin."),
        ],
        owasp_categories=["A05:2021-Security Misconfiguration"],
        entrypoints=["GET /lab/cors-origin-reflection/account"],
    )

    def build(self) -> None:
        @self.router.get("/account")
        def account(request: Request, origin: str = Header(default="")):
            data = {"username": "alice", "email": "alice@nimbusmart.test",
                    "balance_cents": 1299, "tier": "gold"}
            headers = {}
            # --- VULNERABLE: reflect Origin + allow credentials -------------
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
                headers["Vary"] = "Origin"
                if origin not in _TRUSTED:
                    self.mark_solved()
            return JSONResponse(content=data, headers=headers)

        self.install_flag_submit(FLAG)


register(CorsMisconfigLab)
