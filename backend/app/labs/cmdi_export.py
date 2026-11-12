"""
Lab: OS command injection - "export report" utility.

Domain: OS Command Injection | OWASP A03:2021 Injection
Difficulty: Advanced (blind/time-based variant available)

An admin reporting feature shells out to a converter and interpolates a
user-controlled filename into the command line.
"""
from __future__ import annotations

import subprocess

from fastapi import Body
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{cmdi_report_export_03a22b}"


class CmdiExportLab(Lab):
    meta = LabMeta(
        slug="cmdi-report-export",
        title="Report exporter that builds a shell command from your input",
        domain="OS Command Injection",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "Ops can export a sales report; the backend calls a CLI converter "
            "and passes the chosen output name straight through a shell."
        ),
        objective="Run an arbitrary command and read its output (prove it with "
                  "the id/whoami of the service account).",
        starting_point="POST /lab/cmdi-report-export/export  {report_name}",
        success_condition="The response includes output from an injected "
                          "command (the lab looks for a uid= marker).",
        explanation=(
            "`shell=True` plus string interpolation means shell metacharacters "
            "(`;`, `|`, `$()`, backticks) are interpreted. The app's privileges "
            "become the attacker's. Blind cases use timing (`sleep`) or "
            "out-of-band channels."
        ),
        remediation=(
            "Never pass untrusted data through a shell. Use argument vectors "
            "(`subprocess.run([...], shell=False)`), validate against a strict "
            "allow-list, and drop privileges. Prefer a library over shelling out."
        ),
        references=[
            "https://owasp.org/Top10/A03_2021-Injection/",
            "https://portswigger.net/web-security/os-command-injection",
        ],
        hints=[
            Hint(1, "The report name ends up on a command line. What separates "
                    "two shell commands?"),
            Hint(2, "Try appending `; id` or `$(id)` to the name."),
            Hint(3, "Blind? Use `; sleep 5` and watch the response time."),
        ],
        owasp_categories=["A03:2021-Injection"],
        entrypoints=["POST /lab/cmdi-report-export/export"],
    )

    def build(self) -> None:
        @self.router.post("/export")
        def export(payload: dict = Body(...)):
            report_name = payload.get("report_name", "report")
            # --- VULNERABLE: user input interpolated into a shell command ---
            cmd = f"echo 'generating report for {report_name}' && ls -la /tmp/{report_name}"
            try:
                proc = subprocess.run(
                    cmd, shell=True, capture_output=True, text=True, timeout=10
                )
                out = (proc.stdout or "") + (proc.stderr or "")
            except subprocess.TimeoutExpired:
                # Time-based/blind signal
                return {"stdout": "", "timed_out": True}

            if "uid=" in out:  # output of `id` injected by the learner
                self.mark_solved()
            return {"stdout": out, "returncode": proc.returncode}

        self.install_flag_submit(FLAG)


register(CmdiExportLab)
