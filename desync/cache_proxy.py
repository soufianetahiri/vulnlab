"""
Cache lab - CACHING PROXY (the vulnerable device).

Two classic cache mistakes:
  * the cache KEY is the path only - it ignores X-Forwarded-Host even though the
    origin reflects that header into the response (unkeyed input -> poisoning);
  * the cache decides "this is static, cache it" from the URL EXTENSION, not the
    response's content-type or Cache-Control, so a private page requested as
    /account/profile.css gets stored and served to everyone (-> deception).

A real CDN/Varnish would be configured; here we hand-roll the same flawed logic
so students can see cause and effect.
"""
from __future__ import annotations

import asyncio

from http_util import (
    http_response,
    parse_head,
    read_body_content_length,
    read_full_response,
    read_header_block,
)

ORIGIN_HOST, ORIGIN_PORT = "127.0.0.1", 9011
_CACHE: dict[str, bytes] = {}
_STATIC_EXT = (".css", ".js", ".png", ".jpg", ".ico", ".svg", ".woff")


def _cache_key(path: str) -> str:
    # VULNERABLE: key on path only; query + headers ignored
    return path.split("?")[0]


def _should_cache(path: str) -> bool:
    p = path.split("?")[0]
    # VULNERABLE: cache "/" and anything that merely LOOKS static by extension
    return p == "/" or p.endswith(_STATIC_EXT)


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    head = await read_header_block(reader)
    if head is None:
        writer.close()
        return
    start_line, headers = parse_head(head)
    body = await read_body_content_length(
        reader, int(headers.get("content-length", "0") or "0")
    )
    path = start_line.split(" ")[1] if len(start_line.split(" ")) > 1 else "/"
    key = _cache_key(path)

    # Lab-maintenance reset so learners (and the UI) can start from a cold cache.
    if path == "/__reset":
        _CACHE.clear()
        writer.write(http_response("200 OK", "<h1>cache cleared</h1>"))
        await writer.drain()
        writer.close()
        return

    if key in _CACHE:
        resp = _CACHE[key]
        # mark hits so the lab can show what happened
        writer.write(resp.replace(b"\r\n\r\n", b"\r\nX-Cache: HIT\r\n\r\n", 1))
        await writer.drain()
        writer.close()
        return

    # forward to origin (verbatim) on a fresh connection
    o_r, o_w = await asyncio.open_connection(ORIGIN_HOST, ORIGIN_PORT)
    o_w.write(head + body)
    await o_w.drain()
    resp = await read_full_response(o_r)
    o_w.close()
    if resp is None:
        writer.close()
        return

    if _should_cache(path):
        _CACHE[key] = resp

    writer.write(resp.replace(b"\r\n\r\n", b"\r\nX-Cache: MISS\r\n\r\n", 1))
    await writer.drain()
    writer.close()


async def main(host: str = "127.0.0.1", port: int = 9010):
    server = await asyncio.start_server(handle, host, port)
    print(f"[cache] listening on {host}:{port} -> origin {ORIGIN_HOST}:{ORIGIN_PORT}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
