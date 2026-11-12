"""
Lab framework base classes and metadata schema.

Every vulnerability lab in this platform is a subclass of `Lab`. A lab bundles
together: a FastAPI router carrying the (intentionally vulnerable) endpoints,
descriptive metadata, a progressive hint system, a solution checker, and the
remediation/teaching material. Labs self-register via `@register` so the core
can enumerate, enable, disable and reset them independently (spec section 2).

Nothing here is "magic" - a lab is just a small, isolated feature slice with a
documented weakness. Read ADDING_LABS.md for the authoring walkthrough.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Callable

from fastapi import APIRouter, Body
from fastapi.responses import JSONResponse


class Difficulty(IntEnum):
    INTERMEDIATE = 1   # Level 1 - discovery + straightforward exploitation
    ADVANCED = 2       # Level 2 - multi-step, filter bypass, authz interplay
    EXPERT = 3         # Level 3 - chains, blind, business-logic
    RESEARCH = 4       # Level 4 - graduate/research-grade multi-class chains


@dataclass
class Hint:
    """One rung of the progressive hint ladder (spec 5.7)."""
    order: int
    text: str
    cost: int = 0  # optional penalty so a scoreboard can price hint usage


@dataclass
class LabMeta:
    """
    The 10-part lab contract from spec section 5. Everything a learner-facing
    UI needs to render a PortSwigger-style lab card lives here.
    """
    slug: str                       # stable id, e.g. "sqli-login-bypass"
    title: str
    domain: str                     # PortSwigger-style learning domain
    difficulty: Difficulty
    scenario: str                   # (1) realistic scenario
    objective: str                  # (3) clear objective
    starting_point: str             # (4) where to begin investigating
    success_condition: str          # (6) how success is detected
    explanation: str                # (8) technical explanation (post-solve)
    remediation: str                # (9) how to fix it
    references: list[str]           # (10) OWASP / PortSwigger references
    hints: list[Hint] = field(default_factory=list)
    owasp_categories: list[str] = field(default_factory=list)
    entrypoints: list[str] = field(default_factory=list)  # (2)+(5) endpoints


class Lab:
    """
    Base class for a vulnerability lab.

    Subclasses set `meta` and build `router`. The vulnerable code lives in the
    router's handlers. `solved` reflects whether the success condition (6) has
    been met so the dashboard can light up a lab without learner self-report.
    """

    meta: LabMeta

    def __init__(self) -> None:
        self.router = APIRouter()
        self._solved = False
        self.build()

    # --- lifecycle hooks the registry drives (enable/disable/reset) ---------
    def build(self) -> None:
        """Attach routes to self.router. Must be implemented by subclass."""
        raise NotImplementedError

    def seed(self, db) -> None:
        """Insert per-lab seed data. Called on enable + reset. Optional."""
        return None

    def teardown(self, db) -> None:
        """Remove per-lab data/state. Called on disable + before reset."""
        return None

    def reset(self, db) -> None:
        """Restore the lab to its pristine, unsolved state."""
        self.teardown(db)
        self._solved = False
        self.seed(db)


    # --- flag scoring -----------------------------------------------------
    def install_flag_submit(self, flag: str) -> None:
        """Register POST /submit and GET /flag for this lab.

        The flag is the proof, so it is only handed out once the lab's own success
        condition has fired server-side: GET /flag answers 403 until then. That keeps a
        single contract for every backend lab (capture the flag, submit it) without
        leaking the value to a client that has not exploited anything, and without each
        lab having to embed the flag in its exploit response.
        """
        @self.router.get("/flag")
        def flag_value():
            if not self.solved:
                return JSONResponse(status_code=403, content={"error": "solve the lab first"})
            return {"flag": flag}

        @self.router.post("/submit")
        def submit(payload: dict = Body(...)):
            answer = str(payload.get("flag", "")).strip()
            if answer == flag:
                self.mark_solved()
                return {"correct": True, "flag": flag}
            return JSONResponse(status_code=400, content={"correct": False, "error": "not the flag"})

    # --- solve tracking -----------------------------------------------------
    def mark_solved(self) -> None:
        self._solved = True

    @property
    def solved(self) -> bool:
        return self._solved


# --------------------------------------------------------------------------
# Registry: labs declare themselves with @register so the core discovers them
# by importing the labs package. Keeps the core decoupled from the lab list.
# --------------------------------------------------------------------------
_REGISTRY: dict[str, Callable[[], "Lab"]] = {}


def register(factory: Callable[[], "Lab"]) -> Callable[[], "Lab"]:
    """Class decorator: register a Lab subclass by its meta.slug."""
    probe = factory()  # instantiate once to read meta
    slug = probe.meta.slug
    if slug in _REGISTRY:
        raise ValueError(f"duplicate lab slug: {slug}")
    _REGISTRY[slug] = factory
    return factory


def registry() -> dict[str, Callable[[], "Lab"]]:
    return dict(_REGISTRY)
