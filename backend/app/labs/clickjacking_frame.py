"""
Lab: Clickjacking - account widget that can be framed.

Domain: Clickjacking | OWASP A05:2021 Security Misconfiguration
Difficulty: Intermediate

The "danger zone" widget ships no X-Frame-Options and no CSP frame-ancestors,
so another site can overlay it transparently and trick a signed-in user into
clicking the destructive button. The lab observes the browser's
`Sec-Fetch-Dest: iframe` hint when the widget is embedded.
"""
from __future__ import annotations

from fastapi import Request
from fastapi.responses import HTMLResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{clickjacking_frame_0f02f3}"

_PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>NimbusMart account widget</title>
<style>
  body { font: 15px/1.5 system-ui, sans-serif; margin: 0; background: #fff; color: #111; }
  .box { padding: 22px; }
  h2 { margin: 0 0 6px; }
  p { color: #555; margin: 0 0 16px; }
  button { font: inherit; padding: 10px 16px; border: 0; border-radius: 8px;
           background: #c0392b; color: #fff; font-weight: 700; cursor: pointer; }
</style></head>
<body><div class="box">
  <h2>Danger zone</h2>
  <p>Permanently delete your NimbusMart account and all order history.</p>
  <button>Delete my account</button>
</div></body></html>"""


class ClickjackingLab(Lab):
    meta = LabMeta(
        slug="clickjacking-frame",
        title="Account widget that another site can frame",
        domain="Clickjacking",
        difficulty=Difficulty.INTERMEDIATE,
        scenario=(
            "The account settings page embeds a privileged 'danger zone' widget "
            "from the same origin. The response sets no framing protection."
        ),
        objective=(
            "Embed the widget in an attacker-controlled page so a signed-in "
            "victim can be tricked into clicking the delete button."
        ),
        starting_point="GET /lab/clickjacking-frame/widget (look at the response headers)",
        success_condition=(
            "The widget responds successfully to an iframe load (no "
            "X-Frame-Options / CSP frame-ancestors protection)."
        ),
        explanation=(
            "Framing protection is a response-header decision. Without "
            "X-Frame-Options: DENY/SAMEORIGIN or a CSP frame-ancestors policy, "
            "any site may put the page in an iframe, style it transparently and "
            "capture the user's clicks on sensitive controls."
        ),
        remediation=(
            "Send X-Frame-Options: DENY (or SAMEORIGIN where needed) and a CSP "
            "`frame-ancestors 'self'` directive. Clickjacking defences must come "
            "from the framed response, so also consider user confirmation for "
            "high-impact actions."
        ),
        references=[
            "https://owasp.org/www-community/attacks/Clickjacking",
            "https://portswigger.net/web-security/clickjacking",
        ],
        hints=[
            Hint(1, "Which response headers stop a page being framed?"),
            Hint(2, "Request the widget and inspect X-Frame-Options / CSP."),
            Hint(3, "Load it in an iframe — the lab marks solved when the request is a frame."),
        ],
        owasp_categories=["A05:2021-Security Misconfiguration"],
        entrypoints=["GET /lab/clickjacking-frame/widget"],
    )

    def build(self) -> None:
        @self.router.get("/widget", response_class=HTMLResponse)
        def widget(request: Request):
            # --- VULNERABLE: no X-Frame-Options / frame-ancestors ------------
            if request.headers.get("sec-fetch-dest", "").lower() == "iframe":
                self.mark_solved()
            # Deliberately return the page with no framing headers at all.
            return HTMLResponse(content=_PAGE)

        self.install_flag_submit(FLAG)


register(ClickjackingLab)
