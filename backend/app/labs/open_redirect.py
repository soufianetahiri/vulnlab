"""
Lab: Open redirect - SSO return URL that is used without validation.

Domain: Open Redirect | OWASP A01:2021 Broken Access Control
Difficulty: Intermediate

After sign-in the storefront sends the browser to a `next` URL taken straight
from the query string. An attacker can make a trusted NimbusMart link land the
victim on their own site (phishing, OAuth token theft, referrer leakage).
"""
from __future__ import annotations

from urllib.parse import urlparse

from fastapi import Query
from fastapi.responses import RedirectResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{open_redirect_sso_78d7ca}"

_TRUSTED_HOSTS = {"nimbusmart.test", "www.nimbusmart.test", "127.0.0.1", "localhost"}


class OpenRedirectLab(Lab):
    meta = LabMeta(
        slug="open-redirect-sso",
        title="SSO return URL that redirects anywhere",
        domain="Open Redirect",
        difficulty=Difficulty.INTERMEDIATE,
        scenario=(
            "The storefront supports partner links like "
            "/login?next=/account. After authentication it trusts `next`."
        ),
        objective=(
            "Build a NimbusMart link that redirects the browser to a host you "
            "control (for example https://evil.example/phish)."
        ),
        starting_point="GET /lab/open-redirect-sso/login?next=/account",
        success_condition=(
            "The endpoint returns a 302 whose Location host is not a trusted "
            "NimbusMart host."
        ),
        explanation=(
            "Redirect targets taken from user input are an open redirect. The "
            "link starts on the real domain, so victims trust it; it is commonly "
            "chained with OAuth code/token leakage or used for convincing "
            "credential phishing. 'Starts with /' checks and substring host "
            "checks are bypassable (//evil, /\\evil, @ tricks)."
        ),
        remediation=(
            "Only allow relative paths that begin with a single '/' (and not "
            "'//'), or match the destination against an explicit allow-list of "
            "known return URLs. Never reflect arbitrary absolute URLs."
        ),
        references=[
            "https://owasp.org/www-project-web-security-testing-guide/",
            "https://portswigger.net/kb/issues/00500100_open-redirection-reflected",
        ],
        hints=[
            Hint(1, "What happens if next is an absolute URL on another host?"),
            Hint(2, "Set next=https://evil.example/phish and follow the response."),
            Hint(3, "Inspect the Location header; the redirect is issued before any check."),
        ],
        owasp_categories=["A01:2021-Broken Access Control"],
        entrypoints=["GET /lab/open-redirect-sso/login?next="],
    )

    def build(self) -> None:
        @self.router.get("/login")
        def login(next: str = Query(default="/account")):
            # --- VULNERABLE: arbitrary redirect target ---------------------
            parsed = urlparse(next)
            if parsed.hostname and parsed.hostname.lower() not in _TRUSTED_HOSTS:
                self.mark_solved()
            return RedirectResponse(url=next, status_code=302)

        self.install_flag_submit(FLAG)


register(OpenRedirectLab)
