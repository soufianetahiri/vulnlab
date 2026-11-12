"""
Lab: Insecure deserialization - pickled "saved cart" / remember-me blob.

Domain: Insecure Deserialization | OWASP A08:2021 Software & Data Integrity
Difficulty: Expert

The storefront persists a user's cart (and a "remember me" preference) as a
base64-encoded Python pickle in a cookie/field. On load it calls
`pickle.loads` on that attacker-controllable blob - and pickle can reconstruct
arbitrary objects, so a crafted payload runs code during deserialization
(`__reduce__`).
"""
from __future__ import annotations

import base64
import os
import pickle  # noqa: S403 - the vulnerability under study

from fastapi import Body
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{insecure_deser_cart_9f23c2}"

# The lab's proof-of-RCE sentinel. A successful exploit runs code during
# unpickling that writes this file; the endpoint then confirms execution.
_PWN_PATH = "/tmp/deser_pwned"
_PWN_TOKEN = "deser-rce-ok"


class InsecureDeserCartLab(Lab):
    meta = LabMeta(
        slug="insecure-deser-cart",
        title="Saved cart restored with pickle.loads",
        domain="Insecure Deserialization",
        difficulty=Difficulty.EXPERT,
        scenario=(
            "To restore a shopper's cart between visits, the app stores it as a "
            "base64-encoded pickle and loads it back on the next request."
        ),
        objective=(
            "Achieve code execution during cart restore: run a command that "
            f"writes {_PWN_PATH} containing '{_PWN_TOKEN}'."
        ),
        starting_point="POST /lab/insecure-deser-cart/load  {data: <base64 pickle>}",
        success_condition=f"After loading your blob, {_PWN_PATH} exists with the "
                          "expected token (proving deserialization ran your code).",
        explanation=(
            "pickle is not a safe format for untrusted input: during unpickling "
            "it calls an object's `__reduce__` to rebuild it, which can return a "
            "callable + args - e.g. (os.system, ('...',)). Deserialization and "
            "code execution are the same step, so merely loading the blob is "
            "already game over."
        ),
        remediation=(
            "Never unpickle untrusted data. Use a data-only format (JSON) with "
            "an explicit schema; if you must keep binary objects, sign them "
            "(HMAC) and verify before loading, or use a safe serializer. Treat "
            "deserialization as a trust boundary."
        ),
        references=[
            "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
            "https://portswigger.net/web-security/deserialization",
        ],
        hints=[
            Hint(1, "What format is the saved cart in before base64?"),
            Hint(2, "pickle rebuilds objects by calling __reduce__ on load."),
            Hint(3, "Define a class whose __reduce__ returns "
                    "(os.system, ('echo -n deser-rce-ok > /tmp/deser_pwned',)); "
                    "pickle it, base64 it, send it."),
        ],
        owasp_categories=["A08:2021-Software and Data Integrity Failures"],
        entrypoints=["POST /lab/insecure-deser-cart/load"],
    )

    def build(self) -> None:
        @self.router.get("/sample")
        def sample_cart():
            """Benign saved-cart blob so the UI has something to load first."""
            blob = base64.b64encode(
                pickle.dumps({"items": ["Nimbus Wireless Earbuds"], "qty": 1})
            ).decode()
            return {"data": blob, "note": "a normal, benign saved cart"}

        @self.router.post("/load")
        def load(payload: dict = Body(...)):
            data_b64 = payload.get("data", "")
            try:
                blob = base64.b64decode(data_b64)
                # --- VULNERABLE: unpickle attacker-controlled bytes ---------
                obj = pickle.loads(blob)  # noqa: S301
            except Exception as e:
                return JSONResponse(status_code=400, content={"error": str(e)})

            # Confirm whether deserialization executed code (RCE sentinel).
            pwned = False
            if os.path.exists(_PWN_PATH):
                try:
                    with open(_PWN_PATH) as fh:
                        pwned = _PWN_TOKEN in fh.read()
                except OSError:
                    pwned = False
            if pwned:
                self.mark_solved()

            return {"loaded_type": type(obj).__name__, "rce_detected": pwned}

        self.install_flag_submit(FLAG)

    def teardown(self, db) -> None:
        if os.path.exists(_PWN_PATH):
            try:
                os.remove(_PWN_PATH)
            except OSError:
                pass


register(InsecureDeserCartLab)
