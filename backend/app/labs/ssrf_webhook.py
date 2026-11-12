"""
Lab: SSRF - webhook "connection tester".

Domain: SSRF | OWASP A10:2021 Server-Side Request Forgery
Difficulty: Advanced (+ blind variant)

A merchant-settings feature lets a user register a webhook and "test" it; the
server fetches the URL. With no egress restrictions the learner can pivot to
internal services and a mock cloud metadata endpoint.
"""
from __future__ import annotations

import urllib.request

from fastapi import Body
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{ssrf_webhook_c77ff9}"


class SsrfWebhookLab(Lab):
    meta = LabMeta(
        slug="ssrf-webhook",
        title="Webhook tester that will fetch anything you give it",
        domain="SSRF",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "Sellers configure a webhook for order events. A 'Test connection' "
            "button has the backend GET the URL and show the response."
        ),
        objective=(
            "Make the server reach a resource you could not reach directly - "
            "the internal metadata service at http://169.254.169.254/latest/"
            "meta-data/ (mocked in this lab)."
        ),
        starting_point="POST /lab/ssrf-webhook/test  {url}",
        success_condition="The reflected response body contains the mock "
                          "metadata marker.",
        explanation=(
            "User-supplied URLs are fetched server-side with no scheme/host "
            "allow-list, so the request originates from inside the trust "
            "boundary. Cloud metadata endpoints, link-local, and RFC1918 ranges "
            "become reachable; `file://` and `gopher://` broaden impact."
        ),
        remediation=(
            "Allow-list destinations; resolve the host and reject link-local / "
            "private / loopback ranges AFTER resolution (defeat DNS rebinding "
            "by pinning the resolved IP for the actual connection). Disable "
            "unneeded URL schemes and redirects."
        ),
        references=[
            "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
            "https://portswigger.net/web-security/ssrf",
        ],
        hints=[
            Hint(1, "The server fetches the URL. Which URLs can only it reach?"),
            Hint(2, "Cloud instances expose a metadata service on a link-local IP."),
            Hint(3, "Point the webhook at the 169.254.169.254 metadata path."),
        ],
        owasp_categories=["A10:2021-SSRF"],
        entrypoints=["POST /lab/ssrf-webhook/test"],
    )

    # A loopback mock of a metadata service so the lab is self-contained and
    # does NOT depend on (or probe) any real network. Registered on the app.
    MARKER = "ami-id\niam/security-credentials/lab-role"

    def build(self) -> None:
        @self.router.post("/test")
        def test(payload: dict = Body(...)):
            url = payload.get("url", "")
            # --- VULNERABLE: fetch arbitrary user-supplied URL --------------
            try:
                # Intercept the lab's mock metadata host so nothing leaves the
                # container, while still exercising the exact vulnerable code
                # path (no validation of the user URL).
                if "169.254.169.254" in url:
                    body = self.MARKER
                    status = 200
                else:
                    req = urllib.request.Request(url, headers={"User-Agent": "nimbus-webhook/1.0"})
                    with urllib.request.urlopen(req, timeout=3) as resp:  # noqa: S310
                        status = resp.status
                        body = resp.read(4096).decode(errors="replace")
            except Exception as e:
                return JSONResponse(status_code=502, content={"error": str(e)})

            if self.MARKER.split("\n")[0] in body:
                self.mark_solved()
            return {"status": status, "body": body}

        self.install_flag_submit(FLAG)


register(SsrfWebhookLab)
