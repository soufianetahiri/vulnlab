"""
Desync lab - BACK-END origin (framing rule: Transfer-Encoding wins).

The back-end keeps the connection from the front-end alive and parses a stream
of requests from it. When both Content-Length and Transfer-Encoding are present
it honours Transfer-Encoding (chunked) - the opposite of the front-end. That
disagreement is the whole vulnerability (CL.TE).

Any bytes left in the socket buffer after a chunked body are parsed as the
NEXT request (HTTP pipelining) - which is how a smuggled request gets injected
in front of the next thing to arrive on this shared connection.
"""
from __future__ import annotations

import asyncio

from http_util import (
    http_response,
    parse_head,
    read_body_chunked,
    read_body_content_length,
    read_header_block,
)

ADMIN_SECRET = "FLAG{clte_smuggled_past_the_frontend_acl}"


async def handle_connection(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    print(f"[backend] front-end connected from {peer}")
    try:
        while True:
            head = await read_header_block(reader)
            if head is None:
                break
            start_line, headers = parse_head(head)
            # --- FRAMING RULE: Transfer-Encoding takes precedence -----------
            if "chunked" in headers.get("transfer-encoding", "").lower():
                await read_body_chunked(reader)
            else:
                await read_body_content_length(
                    reader, int(headers.get("content-length", "0") or "0")
                )

            method, _, rest = start_line.partition(" ")
            path = rest.split(" ")[0]
            print(f"[backend] parsed request: {method} {path}")

            # The back-end trusts that the front-end already did access control.
            if path.startswith("/admin"):
                body = (f"<h1>Admin panel</h1><p>Internal only.</p>"
                        f"<p>secret: {ADMIN_SECRET}</p>")
                writer.write(http_response("200 OK", body,
                                           {"X-Served": "backend-admin"}))
            else:
                body = "<h1>NimbusMart</h1><p>Welcome to the store.</p>"
                writer.write(http_response("200 OK", body,
                                           {"X-Served": "backend-home"}))
            await writer.drain()
    except Exception as e:  # pragma: no cover - lab diagnostics
        print(f"[backend] connection error: {e}")
    finally:
        writer.close()


async def main(host: str = "127.0.0.1", port: int = 9001):
    server = await asyncio.start_server(handle_connection, host, port)
    print(f"[backend] listening on {host}:{port} (TE-preferring origin)")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
