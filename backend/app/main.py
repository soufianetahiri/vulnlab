"""
VULNLAB application entrypoint.

Wires the control-plane API, the shared auth login, and every registered lab's
router (mounted at /lab/<slug>). Labs are enabled at startup via env for a
batteries-included demo; in a classroom you would enable them from the
dashboard per exercise.
"""
from __future__ import annotations

import os

from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import labs  # noqa: F401 - triggers lab registration
from .api import auth as auth_api
from .api import management as mgmt_api
from .api import storefront as storefront_api
from .api import ui_helper as ui_helper_api
from .core import safety
from .core.db import init_schema
from .core.manager import manager
from .core.seed import seed_shared

app = FastAPI(
    title="VULNLAB - intentionally vulnerable training platform",
    description="For isolated, educational use only. Every endpoint under "
                "/lab is vulnerable by design.",
    version="0.1.0",
)

app.include_router(mgmt_api.router)
app.include_router(auth_api.router)
app.include_router(storefront_api.router)
app.include_router(ui_helper_api.router)


@app.on_event("startup")
def _startup() -> None:
    safety.enforce()
    init_schema()
    seed_shared()
    manager.restore()
    # Mount every lab router once; toggling only affects seed/solve state and
    # what the dashboard advertises. (A stricter build can gate routes on the
    # enabled set via middleware - left as an exercise / see ADDING_LABS.md.)
    for slug in manager.slugs:
        inst = manager.instance(slug)
        app.include_router(inst.router, prefix=f"/lab/{slug}", tags=[inst.meta.domain])
    if os.getenv("ENABLE_ALL_LABS", "yes") == "yes":
        manager.enable_all()


@app.get("/healthz")
def healthz():
    return {"ok": True, "labs": len(manager.slugs)}


# Serve the minimal dashboard if the static dir is present.
_static = os.path.join(os.path.dirname(__file__), "..", "static")
if os.path.isdir(_static):
    app.mount("/ui", StaticFiles(directory=_static, html=True), name="ui")


@app.get("/")
def index():
    return RedirectResponse(url="/ui/", status_code=307)
