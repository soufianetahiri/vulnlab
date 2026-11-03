"""
Self-check: boot the rig in a background thread and run both reference
exploits. Exits 0 only if request smuggling, cache poisoning and cache
deception all succeed. Doubles as the regression harness (see test_desync.py).
"""
from __future__ import annotations

import asyncio
import threading
import time


def _run_servers():
    async def boot():
        import smuggle_backend
        import cache_origin
        asyncio.create_task(smuggle_backend.main())
        asyncio.create_task(cache_origin.main())
        await asyncio.sleep(0.4)
        import smuggle_frontend  # imports here so its asyncio primitives bind to this loop
        import cache_proxy
        asyncio.create_task(smuggle_frontend.main())
        asyncio.create_task(cache_proxy.main())
        await asyncio.Event().wait()

    asyncio.run(boot())


def main() -> int:
    t = threading.Thread(target=_run_servers, daemon=True)
    t.start()
    time.sleep(1.5)  # let all four sockets come up

    import exploit_smuggle
    import exploit_cache

    smuggle_ok = exploit_smuggle.main()
    cache_ok = exploit_cache.main()

    print("\n================ SUMMARY ================")
    print(f"  request smuggling (CL.TE)        : {'PASS' if smuggle_ok else 'FAIL'}")
    print(f"  cache poisoning + deception      : {'PASS' if cache_ok else 'FAIL'}")
    return 0 if (smuggle_ok and cache_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
