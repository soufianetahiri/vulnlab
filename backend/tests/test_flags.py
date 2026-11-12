"""Every backend-scored lab must expose the same flag contract.

The external, metadata-only labs (desync trio + prototype pollution) are exempt: their
vulnerable surface runs in another service that cannot verify a flag itself.
"""
from __future__ import annotations

import re

from app.labs.base import registry

EXTERNAL = {
    "http-request-smuggling-clte",
    "web-cache-poisoning",
    "web-cache-deception",
    "prototype-pollution-node",
}


def _lab(slug: str):
    return registry()[slug]()


def test_every_backend_lab_exposes_post_submit():
    missing = []
    for slug in registry():
        if slug in EXTERNAL:
            continue
        lab = _lab(slug)
        routes = [(getattr(r, "path", ""), getattr(r, "methods", set()) or set()) for r in lab.router.routes]
        if not any(p.endswith("/submit") and "POST" in m for p, m in routes):
            missing.append(slug)
    assert not missing, f"labs without POST /submit: {missing}"


def test_every_backend_lab_has_a_flag_literal():
    import inspect

    missing = []
    for slug in registry():
        if slug in EXTERNAL:
            continue
        mod = inspect.getmodule(type(_lab(slug)))
        src = inspect.getsource(mod) if mod else ""
        if not re.search(r"FLAG\s*=\s*\"FLAG\{[^}]+\}\"", src):
            missing.append(slug)
    assert not missing, f"labs without a flag literal: {missing}"
