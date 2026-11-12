"""Every backend lab: /flag is gated on the lab's own success condition."""
from __future__ import annotations

from app.labs.base import registry

EXTERNAL = {
    "http-request-smuggling-clte",
    "web-cache-poisoning",
    "web-cache-deception",
    "prototype-pollution-node",
}


def _lab(slug: str):
    return registry()[slug]()


def test_every_backend_lab_registers_flag_and_submit():
    missing = []
    for slug in registry():
        if slug in EXTERNAL:
            continue
        routes = [(getattr(r, "path", ""), getattr(r, "methods", set()) or set()) for r in _lab(slug).router.routes]
        has_flag = any(p.endswith("/flag") and "GET" in m for p, m in routes)
        has_submit = any(p.endswith("/submit") and "POST" in m for p, m in routes)
        if not (has_flag and has_submit):
            missing.append(slug)
    assert not missing, f"labs missing /flag or /submit: {missing}"


def test_flag_is_403_before_the_lab_is_solved():
    leaked = []
    for slug in registry():
        if slug in EXTERNAL:
            continue
        lab = _lab(slug)
        for route in lab.router.routes:
            if not (getattr(route, "path", "").endswith("/flag") and "GET" in (getattr(route, "methods", set()) or set())):
                continue
            resp = route.endpoint()
            code = getattr(resp, "status_code", 200)
            if code != 403:
                leaked.append((slug, code))
    assert not leaked, f"labs leaking the flag before solve: {leaked}"
