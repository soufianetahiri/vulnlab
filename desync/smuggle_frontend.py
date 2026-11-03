"""
Desync lab - FRONT-END proxy (framing rule: Content-Length wins) + ACL.

This is the security device students attack. It:
  * enforces access control: any request to /admin is refused with 403 and is
    NEVER forwarded;
  * frames request bodies by Content-Length only (it does not reject a request
    that also carries Transfer-Encoding - that omission is the bug);
  * reuses a SINGLE pooled upstream connection to the back-end and pairs
    responses to waiting clients in FIFO order.

Because the front-end forwards the attacker's whole CL-delimited body as opaque
bytes, a smuggled request hidden in that body slips past the /admin ACL and is
re-parsed by the back-end. The extra back-end response it produces is then
handed to the NEXT client on the shared connection.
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

BACKEND_HOST, BACKEND_PORT = "127.0.0.1", 9001

# FIFO queue of futures, one per forwarded request, awaiting a backend response.
_waiters: "asyncio.Queue[asyncio.Future]" = asyncio.Queue()
_upstream_w: asyncio.StreamWriter | None = None
_fwd_lock = asyncio.Lock()


async def _response_pump(upstream_r: asyncio.StreamReader):
    """Read upstream responses and hand each to the oldest waiting request."""
    while True:
        resp = await read_full_response(upstream_r)
        if resp is None:
            print("[frontend] upstream closed")
            return
        fut = await _waiters.get()  # waits/holds if a response arrives early
        if not fut.done():
            fut.set_result(resp)


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    global _upstream_w
    head = await read_header_block(reader)
    if head is None:
        writer.close()
        return
    start_line, headers = parse_head(head)
    method, _, rest = start_line.partition(" ")
    path = rest.split(" ")[0]

    # --- ACCESS CONTROL at the edge --------------------------------------
    if path.startswith("/admin"):
        writer.write(http_response("403 Forbidden",
                                   "<h1>403</h1><p>Blocked by front-end.</p>"))
        await writer.drain()
        writer.close()
        return

    # --- FRAMING RULE: Content-Length only -------------------------------
    n = int(headers.get("content-length", "0") or "0")
    body = await read_body_content_length(reader, n)
    raw_request = head + body  # forwarded verbatim (smuggle preserved)

    fut: asyncio.Future = asyncio.get_event_loop().create_future()
    async with _fwd_lock:
        _upstream_w.write(raw_request)
        await _upstream_w.drain()
        await _waiters.put(fut)

    resp = await fut
    writer.write(resp)
    await writer.drain()
    writer.close()


async def main(host: str = "127.0.0.1", port: int = 9000):
    global _upstream_w
    upstream_r, _upstream_w = await asyncio.open_connection(BACKEND_HOST, BACKEND_PORT)
    asyncio.create_task(_response_pump(upstream_r))
    server = await asyncio.start_server(handle_client, host, port)
    print(f"[frontend] listening on {host}:{port} (CL-framing + /admin ACL)")
    print(f"[frontend] pooled upstream -> {BACKEND_HOST}:{BACKEND_PORT}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
