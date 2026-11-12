"""
Catalogue entries for the proxy-seam labs.

Request smuggling and web cache attacks require a front-end/back-end topology
with disagreeing parsers (smuggling) or a mis-keyed cache (poisoning/deception)
- things that cannot be faked inside a single FastAPI handler. They therefore
run as a SEPARATE service (see ../../desync/), and these entries expose their
10-part metadata on the dashboard plus an /info endpoint pointing at the live
ports. Solve detection for these runs out-of-band via desync/verify_desync.py
and tests/test_desync.py.
"""
from __future__ import annotations

from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register


class _ExternalLab(Lab):
    """A metadata-only lab whose vulnerable surface lives on the desync service."""
    endpoint_hint: str = ""

    def build(self) -> None:
        @self.router.get("/info")
        def info():
            return JSONResponse(content={
                "runs_on": "the separate 'desync' service (see docker-compose)",
                "connect": self.endpoint_hint,
                "slug": self.meta.slug,
                "note": "Exercised with raw HTTP; see desync/exploit_*.py for the solve.",
                "scoreboard": (
                    "This module is metadata-only: its vulnerable service cannot report back, so "
                    "/status may stay solved=false even after a full exploit. Acceptance is the "
                    "captured flag in a working request/response, not this flag."
                ),
            })


class HttpRequestSmugglingLab(_ExternalLab):
    endpoint_hint = "smuggling front-end at http://127.0.0.1:9000 (CL.TE)"
    meta = LabMeta(
        slug="http-request-smuggling-clte",
        title="CL.TE request smuggling past a front-end ACL",
        domain="HTTP Request Smuggling",
        difficulty=Difficulty.RESEARCH,
        scenario=(
            "A front-end proxy enforces access control and frames requests by "
            "Content-Length; the back-end origin frames by Transfer-Encoding "
            "and reuses the connection."
        ),
        objective="Reach /admin (blocked at the front-end) by smuggling a "
                  "request the back-end parses out of a POST body.",
        starting_point="Raw HTTP to the smuggling front-end (:9000). Burp Repeater "
                       "with 'Update Content-Length' off, or desync/exploit_smuggle.py.",
        success_condition="A follow-up request receives the /admin response "
                          "(the FLAG) the front-end would never allow directly.",
        explanation=(
            "When the two servers disagree on body length, bytes the front-end "
            "counts as body are re-parsed by the back-end as a new request. The "
            "smuggled request is injected ahead of the next request on the "
            "shared upstream connection, bypassing the edge ACL (CL.TE)."
        ),
        remediation=(
            "Normalise/validate framing at the edge: reject messages carrying "
            "both Content-Length and Transfer-Encoding; prefer HTTP/2 to the "
            "back-end; disable upstream connection reuse if parsers can differ; "
            "make front-end and back-end share one strict parser."
        ),
        references=[
            "https://portswigger.net/web-security/request-smuggling",
            "https://owasp.org/www-project-web-security-testing-guide/",
        ],
        hints=[
            Hint(1, "Which header does each hop trust for body length?"),
            Hint(2, "Make the back-end see a chunked body that ends early (0-chunk)."),
            Hint(3, "Everything after 0\\r\\n\\r\\n becomes the smuggled request; "
                    "send a second request to collect its response."),
        ],
        owasp_categories=["A05:2021-Security Misconfiguration"],
        entrypoints=["desync service :9000 (POST / with CL+TE)"],
    )


class WebCachePoisoningLab(_ExternalLab):
    endpoint_hint = "caching proxy at http://127.0.0.1:9010 (GET /)"
    meta = LabMeta(
        slug="web-cache-poisoning",
        title="Cache poisoning via an unkeyed header",
        domain="Web Cache Poisoning",
        difficulty=Difficulty.EXPERT,
        scenario=(
            "A caching proxy keys entries on the URL path only, while the origin "
            "reflects X-Forwarded-Host into an absolute script URL on '/'."
        ),
        objective="Poison the cached copy of '/' so ordinary visitors load a "
                  "script from an attacker-controlled host.",
        starting_point="Send GET / with an X-Forwarded-Host header to :9010, "
                       "then fetch / normally. See desync/exploit_cache.py.",
        success_condition="A request with no special headers returns a response "
                          "containing the attacker's host in the script src.",
        explanation=(
            "Inputs that influence the response but are not part of the cache "
            "key are 'unkeyed'. An attacker sets the unkeyed header once; the "
            "poisoned response is stored and replayed to every later visitor."
        ),
        remediation=(
            "Never reflect unkeyed, attacker-influenced inputs into cacheable "
            "responses; add such inputs to the cache key or strip them; set "
            "correct Vary/Cache-Control; don't trust X-Forwarded-* at the origin."
        ),
        references=[
            "https://portswigger.net/web-security/web-cache-poisoning",
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        ],
        hints=[
            Hint(1, "What does the origin put in the page that you can influence?"),
            Hint(2, "Is that header part of the cache key?"),
            Hint(3, "Prime the cache with X-Forwarded-Host, then request / plainly."),
        ],
        owasp_categories=["A05:2021-Security Misconfiguration"],
        entrypoints=["desync service :9010 (GET / with X-Forwarded-Host)"],
    )


class WebCacheDeceptionLab(_ExternalLab):
    endpoint_hint = "caching proxy at http://127.0.0.1:9010 (GET /account/*.css)"
    meta = LabMeta(
        slug="web-cache-deception",
        title="Cache deception - private page cached as a static asset",
        domain="Web Cache Poisoning",
        difficulty=Difficulty.EXPERT,
        scenario=(
            "The cache stores anything whose URL ends in a static extension; the "
            "origin serves the account page for any /account* path."
        ),
        objective="Get a victim's private account page cached under a static URL "
                  "you can then fetch unauthenticated.",
        starting_point="Lure a logged-in victim to /account/profile.css, then "
                       "fetch the same path yourself. See desync/exploit_cache.py.",
        success_condition="An unauthenticated request to the .css path returns "
                          "the victim's account secret.",
        explanation=(
            "The cache decides 'static, cacheable' from the URL extension, not "
            "the content type. A dynamic, authenticated page requested under a "
            "'.css' suffix is cached and then served to anyone."
        ),
        remediation=(
            "Cache on content-type / explicit Cache-Control, never on extension; "
            "mark authenticated responses no-store; normalise/validate paths so "
            "/account/x.css does not resolve to the account page."
        ),
        references=[
            "https://portswigger.net/web-security/web-cache-deception",
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
        ],
        hints=[
            Hint(1, "Why would a private page ever get cached?"),
            Hint(2, "What makes the proxy think a URL is a static asset?"),
            Hint(3, "Append /profile.css to the account path; the victim's hit "
                    "caches it for you."),
        ],
        owasp_categories=["A05:2021-Security Misconfiguration"],
        entrypoints=["desync service :9010 (GET /account/<name>.css)"],
    )


register(HttpRequestSmugglingLab)
register(WebCachePoisoningLab)
register(WebCacheDeceptionLab)
