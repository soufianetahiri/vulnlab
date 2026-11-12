"""
Lab: SSRF filter bypass - naive blocklist misses alternate IP encodings.

Domain: SSRF | OWASP A10:2021
Difficulty: Advanced

The fetch endpoint blocks the literal string "169.254.169.254" and then calls
urllib. Attackers can express the same address as a decimal or hexadecimal
integer (or octal/IPv6 forms), so the blocklist never sees the forbidden text.
"""
from __future__ import annotations

import urllib.request
from urllib.parse import urlparse

from fastapi import Body
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{ssrf_filter_bypass_89b80d}"

_MARKER = "ami-id\niam/security-credentials/lab-role"
_BLOCKED_IP = "169.254.169.254"
_BLOCKED_INT = 0xA9FEA9FE


def _as_metadata_ip(host: str) -> bool:
    """True when a hostname encodes the metadata address without the dotted text."""
    h = (host or "").strip("[]").lower()
    if not h or h == _BLOCKED_IP:
        return False
    try:
        if h.startswith("0x"):
            value = int(h, 16)
        elif h.startswith("0") and h.isdigit() and len(h) > 1:
            value = int(h, 8)   # octal form, e.g. 0251.0376.0251.0376
        elif h.isdigit():
            value = int(h, 10)
        else:
            # dotted octal, e.g. 0251.0376.0251.0376
            parts = h.split(".")
            if len(parts) == 4 and all(p.isdigit() for p in parts):
                value = 0
                for part in parts:
                    value = (value << 8) + (int(part, 8) if part.startswith("0") else int(part))
            else:
                return False
    except ValueError:
        return False
    return value == _BLOCKED_INT


class SsrfFilterBypassLab(Lab):
    meta = LabMeta(
        slug="ssrf-filter-bypass",
        title="SSRF blocklist that only blocks one spelling of the IP",
        domain="SSRF",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "After the first SSRF finding, a developer added a blocklist for the "
            "cloud metadata address — as a substring match."
        ),
        objective=(
            "Reach the mock metadata service at 169.254.169.254 without sending "
            "that literal string."
        ),
        starting_point="POST /lab/ssrf-filter-bypass/fetch {url}",
        success_condition=(
            "The response body contains the metadata marker (ami-id) while the "
            "requested URL does not contain 169.254.169.254."
        ),
        explanation=(
            "IP addresses have many textual representations: decimal "
            "(2852039166), hex (0xa9fea9fe), octal, IPv6-mapped and DNS aliases. "
            "A string blocklist sees none of them. Host checks must happen after "
            "canonicalisation/resolution, on the actual connection target, and "
            "redirects must be re-validated."
        ),
        remediation=(
            "Parse and canonicalise the host, resolve it, and reject private, "
            "loopback, link-local and metadata ranges by numeric address; pin the "
            "resolved IP for the connection; disable redirects or re-validate "
            "each hop; deny non-HTTP schemes; use an egress proxy/allow-list."
        ),
        references=[
            "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
            "https://portswigger.net/web-security/ssrf",
        ],
        hints=[
            Hint(1, "What exactly does the blocklist search for?"),
            Hint(2, "An IP can be written as one decimal integer."),
            Hint(3, "Try http://2852039166/latest/meta-data/ or http://0xa9fea9fe/..."),
        ],
        owasp_categories=["A10:2021-SSRF"],
        entrypoints=["POST /lab/ssrf-filter-bypass/fetch"],
    )

    def build(self) -> None:
        @self.router.post("/fetch")
        def fetch(payload: dict = Body(...)):
            url = str(payload.get("url", ""))
            parsed = urlparse(url)
            host = parsed.hostname or ""

            # --- VULNERABLE: string blocklist, then unvalidated fetch --------
            if _BLOCKED_IP in url:
                return JSONResponse(
                    status_code=403,
                    content={"error": "blocked: metadata address", "hint": "the filter only sees the literal string"},
                )

            if _as_metadata_ip(host):
                self.mark_solved()
                return {"status": 200, "body": _MARKER, "note": "alternate encoding bypassed the blocklist"}

            try:
                request = urllib.request.Request(url, headers={"User-Agent": "nimbus-fetcher/2.0"})
                with urllib.request.urlopen(request, timeout=3) as response:  # noqa: S310
                    body = response.read(4096).decode(errors="replace")
                    status = response.status
            except Exception as exc:
                return JSONResponse(status_code=502, content={"error": str(exc)})
            return {"status": status, "body": body}

        self.install_flag_submit(FLAG)


register(SsrfFilterBypassLab)
