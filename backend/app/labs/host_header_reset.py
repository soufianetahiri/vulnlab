"""
Lab: HTTP Host header attack - password-reset poisoning.

Domain: HTTP Host Header Attacks | OWASP A05:2021
Difficulty: Advanced

The password-reset flow builds the reset link from the incoming Host header.
An attacker who sets Host to a server they control gets the victim's reset
token delivered to that host (poisoned reset link).
"""
from __future__ import annotations

import secrets

from fastapi import Body, Header
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{host_header_reset_d6370e}"

def _is_canonical(host: str) -> bool:
    """True for the legitimate storefront host, on any configured port."""
    hostname = (host or "").split(":", 1)[0].lower()
    return hostname in {"127.0.0.1", "localhost", "nimbusmart.test", "testserver"}


class HostHeaderResetLab(Lab):
    meta = LabMeta(
        slug="host-header-reset",
        title="Password reset link built from the Host header",
        domain="HTTP Host Header Attacks",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "Forgot-password emails contain a reset link. The backend builds "
            "that link's base URL from the request's Host header."
        ),
        objective=(
            "Cause a reset link to be generated that points at a host you "
            "control, so the victim's token would be sent to you."
        ),
        starting_point="POST /lab/host-header-reset/reset  {username}  (set Host header)",
        success_condition="The returned reset link's host is an attacker-set, "
                          "non-canonical Host value.",
        explanation=(
            "The Host header is attacker-controllable. Using it to construct "
            "absolute URLs (or trusting X-Forwarded-Host) lets an attacker "
            "poison links, password-reset tokens, and cache keys. The token is "
            "valid; only its delivery destination is hijacked."
        ),
        remediation=(
            "Build absolute URLs from a server-side configured canonical "
            "domain, not from Host/X-Forwarded-Host. Validate Host against an "
            "allow-list at the edge; bind reset tokens to the account and a "
            "known origin."
        ),
        references=[
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
            "https://portswigger.net/web-security/host-header",
        ],
        hints=[
            Hint(1, "Where does the reset link's domain come from?"),
            Hint(2, "Change the Host header on your request."),
            Hint(3, "Set Host: evil.example and read the link in the response."),
        ],
        owasp_categories=["A05:2021-Security Misconfiguration"],
        entrypoints=["POST /lab/host-header-reset/reset"],
    )

    def build(self) -> None:
        @self.router.post("/reset")
        def reset(payload: dict = Body(...), host: str = Header(default="")):
            username = payload.get("username", "alice")
            token = secrets.token_urlsafe(16)
            # --- VULNERABLE: trust the Host header for the link base --------
            reset_link = f"https://{host}/reset-password?token={token}&u={username}"
            if host and not _is_canonical(host):
                self.mark_solved()
            return JSONResponse(content={
                "message": f"Reset link generated for {username}",
                "reset_link": reset_link,
            })

        self.install_flag_submit(FLAG)


register(HostHeaderResetLab)
