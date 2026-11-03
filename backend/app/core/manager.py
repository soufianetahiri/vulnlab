"""
Lab manager - the modular enable / disable / reset core (spec 2 + 4).

The manager owns the lifecycle of every registered lab and exposes it to the
API. Each lab is mountable at /lab/<slug>/... independently; toggling a lab
adds or removes its router from the live app, and resetting re-seeds just that
lab's data. State is kept in-process and in Redis so toggles survive a worker
recycle in a multi-worker deployment.
"""
from __future__ import annotations

import json
from typing import Optional

import redis

from ..labs.base import Lab, registry
from .config import settings
from .db import get_conn


class LabManager:
    def __init__(self) -> None:
        self._factories = registry()
        self._instances: dict[str, Lab] = {}
        self._enabled: set[str] = set()
        try:
            self._redis: Optional[redis.Redis] = redis.from_url(
                settings.REDIS_URL, decode_responses=True
            )
            self._redis.ping()
        except Exception:
            self._redis = None  # Redis optional; fall back to in-proc state

    # --- discovery ---------------------------------------------------------
    @property
    def slugs(self) -> list[str]:
        return sorted(self._factories)

    def meta(self, slug: str):
        return self._instance(slug).meta

    def instance(self, slug: str) -> Lab:
        return self._instance(slug)

    def _instance(self, slug: str) -> Lab:
        if slug not in self._factories:
            raise KeyError(slug)
        if slug not in self._instances:
            self._instances[slug] = self._factories[slug]()
        return self._instances[slug]

    # --- lifecycle ---------------------------------------------------------
    def is_enabled(self, slug: str) -> bool:
        return slug in self._enabled

    def enable(self, slug: str) -> None:
        lab = self._instance(slug)
        with get_conn() as conn:
            lab.seed(conn)
        self._enabled.add(slug)
        self._persist()

    def disable(self, slug: str) -> None:
        lab = self._instance(slug)
        with get_conn() as conn:
            lab.teardown(conn)
        self._enabled.discard(slug)
        self._persist()

    def reset(self, slug: str) -> None:
        lab = self._instance(slug)
        with get_conn() as conn:
            lab.reset(conn)

    def reset_all(self) -> None:
        for slug in list(self._enabled):
            self.reset(slug)

    def enable_all(self) -> None:
        for slug in self.slugs:
            self.enable(slug)

    # --- persistence of the enabled set ------------------------------------
    def _persist(self) -> None:
        if self._redis:
            self._redis.set("vulnlab:enabled", json.dumps(sorted(self._enabled)))

    def restore(self) -> None:
        if self._redis:
            raw = self._redis.get("vulnlab:enabled")
            if raw:
                for slug in json.loads(raw):
                    if slug in self._factories:
                        self.enable(slug)


manager = LabManager()
