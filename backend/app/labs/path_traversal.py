"""
Lab: Path traversal - invoice download that trusts the filename.

Domain: Path Traversal | OWASP A01:2021 Broken Access Control
Difficulty: Intermediate

The download endpoint joins a user-supplied filename to a base directory and
opens it without normalising or checking containment, so ../ escapes the
invoices folder and reads any file the service account can access.
"""
from __future__ import annotations

import os

from fastapi import Query
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{path_traversal_invoice_a0707c}"

_BASE = "/tmp/invoices"
_SECRET_PATH = "/tmp/traversal_secret"
_SECRET = "PATH-TRAVERSAL-SECRET-4b1d: partner contract key"
_INVOICES = {
    "INV-1001.txt": "Invoice INV-1001\nNimbus Wireless Earbuds x1\nTotal: $79.99\n",
    "INV-1002.txt": "Invoice INV-1002\nNimbus Smart Scale x2\nTotal: $99.98\n",
}


class PathTraversalLab(Lab):
    meta = LabMeta(
        slug="path-traversal-invoice",
        title="Invoice download that trusts the filename",
        domain="Path Traversal",
        difficulty=Difficulty.INTERMEDIATE,
        scenario=(
            "B2B customers download invoices by name from a shared directory. "
            "The handler concatenates the requested name onto the invoices path."
        ),
        objective=(
            "Escape the invoices directory and read the partner contract key "
            "stored at /tmp/traversal_secret."
        ),
        starting_point="GET /lab/path-traversal-invoice/download?file=INV-1001.txt",
        success_condition="The response contains PATH-TRAVERSAL-SECRET.",
        explanation=(
            "Joining untrusted input to a filesystem path without normalisation "
            "lets ../ walk out of the intended directory (and absolute paths "
            "replace it entirely). The process can then read any file its OS "
            "user can reach, including configuration, keys and /etc/passwd."
        ),
        remediation=(
            "Resolve the real path (os.path.realpath) and assert it is still "
            "inside the base directory; better, address files by an opaque id "
            "looked up in a table, never by a name supplied by the client."
        ),
        references=[
            "https://owasp.org/www-community/attacks/Path_Traversal",
            "https://portswigger.net/web-security/file-path-traversal",
        ],
        hints=[
            Hint(1, "The filename is used as-is. What does ../ do?"),
            Hint(2, "The base directory is /tmp/invoices — climb up one level."),
            Hint(3, "Try file=../traversal_secret."),
        ],
        owasp_categories=["A01:2021-Broken Access Control"],
        entrypoints=["GET /lab/path-traversal-invoice/download?file="],
    )

    def build(self) -> None:
        @self.router.get("/download")
        def download(file: str = Query(default="INV-1001.txt")):
            # --- VULNERABLE: no normalisation / containment check ------------
            path = os.path.join(_BASE, file)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
            except OSError as exc:
                return JSONResponse(status_code=404, content={"error": str(exc), "path": path})

            if _SECRET in content:
                self.mark_solved()
            return {"file": file, "resolved_path": path, "content": content}

        self.install_flag_submit(FLAG)

    def seed(self, db) -> None:
        os.makedirs(_BASE, exist_ok=True)
        for name, body in _INVOICES.items():
            path = os.path.join(_BASE, name)
            if not os.path.exists(path):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(body)
        if not os.path.exists(_SECRET_PATH):
            with open(_SECRET_PATH, "w", encoding="utf-8") as fh:
                fh.write(_SECRET)


register(PathTraversalLab)
