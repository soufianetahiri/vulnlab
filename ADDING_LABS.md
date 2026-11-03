# Adding a lab

A lab is a single module in `backend/app/labs/` that subclasses `Lab`, fills in
the 10-part `LabMeta`, builds its router, and calls `register(...)`. The core
discovers it the moment you import it from `labs/__init__.py`.

To give the lab a bespoke browser console, add an entry (same slug) to the
`consoles` map in `backend/static/app.js`; otherwise the UI still renders the
brief, hints and raw endpoints.

## 1. Copy the skeleton

```python
# backend/app/labs/pathtrav_download.py
from fastapi import Query
from fastapi.responses import PlainTextResponse
from .base import Difficulty, Hint, Lab, LabMeta, register


class PathTraversalLab(Lab):
    meta = LabMeta(
        slug="path-traversal-invoice",          # unique, kebab-case
        title="Invoice download that trusts the filename",
        domain="Path Traversal",
        difficulty=Difficulty.INTERMEDIATE,
        scenario="Customers download invoices by filename.",
        objective="Read /etc/passwd via the download parameter.",
        starting_point="GET /lab/path-traversal-invoice/download?file=INV-1.txt",
        success_condition="Response contains a root:x:0:0 line.",
        explanation="User input is joined to a base dir with no normalisation...",
        remediation="Resolve the real path and assert it stays under the base "
                    "dir; use an allow-list of ids, not raw filenames.",
        references=[
            "https://owasp.org/www-community/attacks/Path_Traversal",
            "https://portswigger.net/web-security/file-path-traversal",
        ],
        hints=[
            Hint(1, "The filename is used as-is. What does ../ do?"),
            Hint(2, "Climb out of the invoices directory."),
            Hint(3, "Depth matters: try several ../ segments."),
        ],
        owasp_categories=["A01:2021-Broken Access Control"],
        entrypoints=["GET /lab/path-traversal-invoice/download"],
    )

    def build(self) -> None:
        @self.router.get("/download", response_class=PlainTextResponse)
        def download(file: str = Query(...)):
            # --- VULNERABLE: no path normalisation / containment check ------
            path = f"/srv/invoices/{file}"
            with open(path) as fh:          # noqa: S110 (intentional)
                data = fh.read()
            if "root:x:0:0" in data:
                self.mark_solved()
            return data

    # Optional: seed()/teardown() for per-lab rows or files.
```

## 2. Register it

Add the module to `backend/app/labs/__init__.py`:

```python
from . import pathtrav_download  # noqa: F401
```

`register(PathTraversalLab)` (call it at the bottom of your module) wires it
into the catalogue, dashboard, and lifecycle controls automatically.

## Rules that keep labs clean

1. **One weakness per lab.** Use parameterised queries / correct auth for
   everything that is *not* the lesson, so nothing leaks by accident.
2. **Server-side solve detection.** Call `self.mark_solved()` when the success
   condition is observed, so the scoreboard needs no self-report.
3. **Progressive hints.** Order them from nudge → concrete, with increasing
   `cost` if you run a scoreboard.
4. **Make it resettable.** Put any mutable state in `seed()`/`teardown()` so
   `reset()` restores a pristine, unsolved lab between cohorts.
5. **Map it.** Fill `owasp_categories` and `references` — the metadata test
   enforces the full contract (`pytest tests/test_registry.py`).
6. **Add a reference solve.** A test in `test_integration.py` doubles as the
   answer key and a regression guard. Run all reference solutions with
   `./verify.sh` (or `.\verify.ps1`).

Labs whose vulnerability needs a real proxy parser or a non-Python runtime
(smuggling, cache attacks, prototype pollution) keep their metadata in
`backend/app/labs/<name>_catalog.py` and run the vulnerable server as a
separate compose service, with the reference exploit next to that server.

## Difficulty tiers (spec §4)

- `INTERMEDIATE` — discovery + straightforward exploitation, guided hints.
- `ADVANCED` — multi-step, filter bypass, authz interplay, Burp-assisted.
- `EXPERT` — chains, blind, business logic, non-obvious paths.
- `RESEARCH` — multi-class chains, race/smuggling/cache, source-analysis-grade.
  Do not make these solvable by payload substitution alone.

## Toward full taxonomy coverage

The shipped set covers injection, access control, JWT, SSRF, command injection,
XSS, a race condition, NoSQL injection, SSTI, XXE, mass assignment, GraphQL,
CORS, host-header attacks, insecure deserialization, request smuggling, cache
poisoning/deception, and prototype pollution.
