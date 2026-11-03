"""
Boot-time safety rails.

A deliberately vulnerable application is safe only while it stays isolated.
These checks make "safe for controlled educational use" (spec 1) the default
and force the operator to make an explicit, logged choice to run it - the same
philosophy DVWA and Juice Shop use. None of this makes the labs less
vulnerable; it just stops the whole thing from being stood up on the open
internet by accident.
"""
from __future__ import annotations

import sys

from .config import settings

BANNER = """
============================================================
  VULNLAB - intentionally vulnerable training application
  DO NOT deploy on a public network or alongside real data.
  Run only inside an isolated lab (Docker network / VM).
============================================================
"""


def enforce() -> None:
    print(BANNER, file=sys.stderr)

    if not settings.UNSAFE_ACK:
        raise SystemExit(
            "Refusing to start: set I_UNDERSTAND_THIS_IS_VULNERABLE=yes to "
            "acknowledge this app is insecure by design and is isolated."
        )

    # Soft warning if someone points it at something that looks like prod.
    url = settings.DATABASE_URL.lower()
    if any(h in url for h in ("rds.amazonaws", "prod", ".internal", "db.corp")):
        print(
            "WARNING: DATABASE_URL looks production-like. This app will create "
            "and expose exploitable data. Aborting is strongly advised.",
            file=sys.stderr,
        )
