"""
Catalogue entry for the Node prototype-pollution lab.

The vulnerability is JavaScript-runtime-specific (Object.prototype), so it runs
as a separate Node service (../../node-protopollution/) rather than inside the
Python backend. This entry carries the 10-part metadata for the dashboard and
an /info endpoint pointing at the live port; it is solved out-of-band against
:9020 (see that folder's exploit.js).
"""
from __future__ import annotations

from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register


class PrototypePollutionLab(Lab):
    meta = LabMeta(
        slug="prototype-pollution-node",
        title="Prototype pollution via an unguarded deep-merge",
        domain="Prototype Pollution",
        difficulty=Difficulty.EXPERT,
        scenario=(
            "A Node settings API deep-merges user JSON into a config object. An "
            "authorization check elsewhere reads obj.isAdmin."
        ),
        objective="Pollute Object.prototype so a fresh, unprivileged user object "
                  "reports isAdmin:true.",
        starting_point="POST /merge on the node service (:9020), then GET /me. "
                       "See node-protopollution/exploit.js.",
        success_condition="GET /me returns isAdmin:true though nothing in /me "
                          "sets it (inherited from the polluted prototype).",
        explanation=(
            "A recursive merge that assigns target[key]=... for key '__proto__' "
            "writes to Object.prototype. Every object then inherits the injected "
            "property, turning a settings merge into a global privilege-"
            "escalation (and DoS / gadget) primitive."
        ),
        remediation=(
            "Reject or scrub __proto__/constructor/prototype keys; use "
            "Object.create(null) or Map for untrusted key-value data; validate "
            "against a schema; use a patched merge (lodash >=4.17.5); consider "
            "freezing Object.prototype."
        ),
        references=[
            "https://portswigger.net/web-security/prototype-pollution",
            "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
        ],
        hints=[
            Hint(1, "Where does the merge put a key literally named __proto__?"),
            Hint(2, "Setting a property on __proto__ writes to the prototype."),
            Hint(3, 'POST /merge {"__proto__":{"isAdmin":true}} then GET /me.'),
        ],
        owasp_categories=["A08:2021-Software and Data Integrity Failures"],
        entrypoints=["node service :9020 (POST /merge, GET /me)"],
    )

    endpoint_hint = "node prototype-pollution service at http://127.0.0.1:9020"

    def build(self) -> None:
        @self.router.get("/info")
        def info():
            return JSONResponse(content={
                "runs_on": "the separate 'protopollution' node service",
                "connect": self.endpoint_hint,
                "slug": self.meta.slug,
                "note": "See node-protopollution/exploit.js for the solve.",
                "scoreboard": (
                    "This module is metadata-only: its vulnerable service cannot report back, so "
                    "/status may stay solved=false even after a full exploit. Acceptance is the "
                    "captured flag in a working request/response, not this flag."
                ),
            })


register(PrototypePollutionLab)
