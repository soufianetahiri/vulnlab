"""
Regression tests for the proxy-seam rig. Self-hosting: boots the four servers
in a background thread, then runs the reference exploits. No external services.

    cd desync && pytest test_desync.py
"""
from __future__ import annotations

import asyncio
import threading
import time

import pytest


@pytest.fixture(scope="module", autouse=True)
def rig():
    def _run():
        async def boot():
            import smuggle_backend
            import cache_origin
            asyncio.create_task(smuggle_backend.main())
            asyncio.create_task(cache_origin.main())
            await asyncio.sleep(0.4)
            import smuggle_frontend
            import cache_proxy
            asyncio.create_task(smuggle_frontend.main())
            asyncio.create_task(cache_proxy.main())
            await asyncio.Event().wait()
        asyncio.run(boot())

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    time.sleep(1.5)
    yield


def test_request_smuggling_clte():
    import exploit_smuggle
    assert exploit_smuggle.main() is True


def test_cache_poisoning():
    import exploit_cache
    assert exploit_cache.poisoning() is True


def test_cache_deception():
    import exploit_cache
    assert exploit_cache.deception() is True
