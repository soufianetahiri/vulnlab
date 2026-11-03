"""
Launch the whole desync rig in one process (for Docker / local use).

Exposes two attack surfaces:
  * :9000  smuggling front-end (back-end origin :9001 is internal)
  * :9010  caching proxy        (origin :9011 is internal)
"""
from __future__ import annotations

import asyncio


async def boot():
    import smuggle_backend
    import cache_origin
    asyncio.create_task(smuggle_backend.main("0.0.0.0", 9001))
    asyncio.create_task(cache_origin.main("0.0.0.0", 9011))
    await asyncio.sleep(0.4)
    import smuggle_frontend
    import cache_proxy
    asyncio.create_task(smuggle_frontend.main("0.0.0.0", 9000))
    asyncio.create_task(cache_proxy.main("0.0.0.0", 9010))
    print("desync rig up: smuggling :9000, cache :9010")
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(boot())
