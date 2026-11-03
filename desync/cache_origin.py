"""
Cache lab - ORIGIN server.

Two intentional weaknesses that only bite once a cache sits in front of it:
  * GET / reflects the X-Forwarded-Host header into an absolute <script src>
    (an attacker-influenced, unkeyed input -> cache poisoning gadget);
  * GET /account<anything> returns the caller's private account page based on
    their session cookie, and loose routing serves it even for static-looking
    sub-paths like /account/profile.css (-> cache deception gadget).
"""
from __future__ import annotations

import asyncio

from http_util import (
    http_response,
    parse_head,
    read_body_content_length,
    read_header_block,
)

VICTIM_SECRET = "ACCOUNT-SECRET victim: card ending 4417, balance EUR 12.99"


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        while True:
            head = await read_header_block(reader)
            if head is None:
                break
            start_line, headers = parse_head(head)
            await read_body_content_length(
                reader, int(headers.get("content-length", "0") or "0")
            )
            method, _, rest = start_line.partition(" ")
            path = rest.split(" ")[0].split("?")[0]

            if path == "/":
                # VULNERABLE: reflect attacker-controllable header into markup
                xfh = headers.get("x-forwarded-host", "cdn.nimbusmart.test")
                body = (f"<h1>NimbusMart</h1>"
                        f'<script src="https://{xfh}/static/app.js"></script>')
                writer.write(http_response("200 OK", body))
            elif path.startswith("/account"):
                # loose routing: any /account* path serves the account page
                cookie = headers.get("cookie", "")
                if "session=" in cookie:
                    body = f"<h1>Your account</h1><p>{VICTIM_SECRET}</p>"
                else:
                    body = "<h1>Your account</h1><p>Please log in.</p>"
                writer.write(http_response("200 OK", body))
            else:
                writer.write(http_response("404 Not Found", "<h1>404</h1>"))
            await writer.drain()
    except Exception as e:  # pragma: no cover
        print(f"[origin] error: {e}")
    finally:
        writer.close()


async def main(host: str = "127.0.0.1", port: int = 9011):
    server = await asyncio.start_server(handle, host, port)
    print(f"[origin] listening on {host}:{port}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
