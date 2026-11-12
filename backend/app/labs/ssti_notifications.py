"""
Lab: Server-Side Template Injection (SSTI) -> RCE.

Domain: SSTI | OWASP A03:2021 Injection
Difficulty: Expert

A merchant "notification template" feature lets sellers preview a template with
their store's variables. The backend renders the attacker-controlled string
with a full (non-sandboxed) Jinja2 environment, so template expressions are
evaluated server-side and can escape to arbitrary code execution.
"""
from __future__ import annotations

import os

from fastapi import Body
from fastapi.responses import JSONResponse
from jinja2 import Environment

from .base import Difficulty, Hint, Lab, LabMeta, register


_FLAG_PATH = "/tmp/ssti_flag"
_FLAG = "FLAG{ssti_to_rce_via_jinja_globals}"


class SstiNotificationsLab(Lab):
    meta = LabMeta(
        slug="ssti-notifications",
        title="Template preview that renders the template you send it",
        domain="SSTI",
        difficulty=Difficulty.EXPERT,
        scenario=(
            "Sellers design order-notification emails with placeholders like "
            "{{ store.name }} and hit Preview to see them rendered."
        ),
        objective=(
            "Confirm template evaluation, then escape the template context to "
            "execute a command and read the flag at /tmp/ssti_flag."
        ),
        starting_point="POST /lab/ssti-notifications/preview  {template}",
        success_condition="The rendered output contains the flag, proving code "
                          "execution (not just arithmetic evaluation).",
        explanation=(
            "User input is compiled and executed as a Jinja2 template. `{{7*7}}` "
            "returning 49 proves injection; from there Python objects reachable "
            "through the template (e.g. `cycler.__init__.__globals__.os`) give "
            "access to `os.popen`, turning SSTI into RCE. A non-sandboxed "
            "environment offers no barrier."
        ),
        remediation=(
            "Never render user input as a template. Use a logic-less format "
            "with a fixed template and data-only substitution, or Jinja2's "
            "SandboxedEnvironment with an allow-list; separate template source "
            "(trusted) from data (untrusted)."
        ),
        references=[
            "https://owasp.org/www-project-web-security-testing-guide/",
            "https://portswigger.net/web-security/server-side-template-injection",
        ],
        hints=[
            Hint(1, "Send {{7*7}} as the template. What comes back?"),
            Hint(2, "Reach a Python object's __globals__ from inside the template."),
            Hint(3, "{{ cycler.__init__.__globals__.os.popen('cat /tmp/ssti_flag').read() }}"),
        ],
        owasp_categories=["A03:2021-Injection"],
        entrypoints=["POST /lab/ssti-notifications/preview"],
    )

    def build(self) -> None:
        @self.router.post("/preview")
        def preview(payload: dict = Body(...)):
            template = payload.get("template", "")
            store = {"name": "Nimbus Store", "owner": "seller@nimbusmart.test"}
            try:
                # --- VULNERABLE: compile+render attacker-controlled template -
                env = Environment()  # NOT sandboxed, on purpose
                rendered = env.from_string(template).render(store=store)
            except Exception as e:
                return JSONResponse(status_code=400, content={"error": str(e)})

            if _FLAG in rendered:
                self.mark_solved()
            return {"rendered": rendered}

        self.install_flag_submit(_FLAG)

    def seed(self, db) -> None:
        if not os.path.exists(_FLAG_PATH):
            with open(_FLAG_PATH, "w") as fh:
                fh.write(_FLAG)

    def teardown(self, db) -> None:
        # keep the flag file; it is inert without the vuln
        return None


register(SstiNotificationsLab)
