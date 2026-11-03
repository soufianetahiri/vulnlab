"""
Management + metadata API.

Instructor/learner-facing control plane: list labs, read the 10-part metadata,
reveal hints progressively, check solve status, and enable/disable/reset each
lab independently (spec 2 + 4). This is the only place that should expose
answers/flags, and it is separated so a deployment can lock it down (e.g. only
the instructor host) while the vulnerable labs stay open to students.
"""
from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, HTTPException

from ..core.manager import manager

router = APIRouter(prefix="/api", tags=["management"])


@router.get("/labs")
def list_labs():
    out = []
    for slug in manager.slugs:
        m = manager.meta(slug)
        out.append({
            "slug": m.slug,
            "title": m.title,
            "domain": m.domain,
            "difficulty": int(m.difficulty),
            "difficulty_name": m.difficulty.name,
            "enabled": manager.is_enabled(slug),
            "solved": manager.instance(slug).solved,
            "owasp": m.owasp_categories,
        })
    return {"labs": out, "count": len(out)}


@router.get("/labs/{slug}")
def lab_detail(slug: str):
    try:
        m = manager.meta(slug)
    except KeyError:
        raise HTTPException(404, "no such lab")
    d = asdict(m)
    d["difficulty"] = int(m.difficulty)
    d["difficulty_name"] = m.difficulty.name
    # Hints are returned without text by default so a UI can reveal on demand.
    d["hints"] = [{"order": h.order, "cost": h.cost} for h in m.hints]
    d["enabled"] = manager.is_enabled(slug)
    d["solved"] = manager.instance(slug).solved
    return d


@router.get("/labs/{slug}/hint/{order}")
def reveal_hint(slug: str, order: int):
    try:
        m = manager.meta(slug)
    except KeyError:
        raise HTTPException(404, "no such lab")
    for h in m.hints:
        if h.order == order:
            return {"order": h.order, "text": h.text, "cost": h.cost}
    raise HTTPException(404, "no such hint")


@router.get("/labs/{slug}/status")
def lab_status(slug: str):
    try:
        inst = manager.instance(slug)
    except KeyError:
        raise HTTPException(404, "no such lab")
    return {"slug": slug, "enabled": manager.is_enabled(slug), "solved": inst.solved}


# --- lifecycle controls (guard these in a real deployment) -----------------
@router.post("/labs/{slug}/enable")
def enable(slug: str):
    try:
        manager.enable(slug)
    except KeyError:
        raise HTTPException(404, "no such lab")
    return {"slug": slug, "enabled": True}


@router.post("/labs/{slug}/disable")
def disable(slug: str):
    try:
        manager.disable(slug)
    except KeyError:
        raise HTTPException(404, "no such lab")
    return {"slug": slug, "enabled": False}


@router.post("/labs/{slug}/reset")
def reset(slug: str):
    try:
        manager.reset(slug)
    except KeyError:
        raise HTTPException(404, "no such lab")
    return {"slug": slug, "reset": True}


@router.post("/labs/reset-all")
def reset_all():
    manager.reset_all()
    return {"reset": "all-enabled"}
