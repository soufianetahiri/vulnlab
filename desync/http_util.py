"""
Minimal async HTTP/1.1 read helpers shared by the desync rig.

These are deliberately small and permissive - the whole point of the request
smuggling lab is that the front-end and back-end parse the SAME bytes with
DIFFERENT framing rules. Production servers are hardened against this; to teach
it faithfully we implement the two inconsistent parsers on purpose.
"""
from __future__ import annotations

import asyncio
from typing import Optional


async def read_header_block(reader: asyncio.StreamReader) -> Optional[bytes]:
    """Read bytes up to and including the CRLFCRLF that ends the headers."""
    try:
        return await reader.readuntil(b"\r\n\r\n")
    except (asyncio.IncompleteReadError, ConnectionError):
        return None


def parse_head(head: bytes) -> tuple[str, dict[str, str]]:
    """Return (start_line, headers) with lowercased header names."""
    text = head.decode("latin1")
    lines = text.split("\r\n")
    start_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return start_line, headers


async def read_body_content_length(reader: asyncio.StreamReader, n: int) -> bytes:
    if n <= 0:
        return b""
    try:
        return await reader.readexactly(n)
    except asyncio.IncompleteReadError as e:
        return e.partial


async def read_body_chunked(reader: asyncio.StreamReader) -> bytes:
    """
    Consume a chunked body up to and including the terminating 0-length chunk.
    Returns the decoded body (the lab only needs framing, not the content).
    """
    body = bytearray()
    while True:
        size_line = await reader.readuntil(b"\r\n")
        size_str = size_line.split(b";")[0].strip()
        try:
            size = int(size_str, 16)
        except ValueError:
            break
        if size == 0:
            # trailing CRLF after the final chunk
            try:
                await reader.readuntil(b"\r\n")
            except Exception:
                pass
            break
        chunk = await reader.readexactly(size)
        body.extend(chunk)
        await reader.readexactly(2)  # consume CRLF after chunk
    return bytes(body)


def http_response(status: str, body: str, extra_headers: Optional[dict] = None) -> bytes:
    body_b = body.encode()
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": str(len(body_b)),
        "Connection": "keep-alive",
    }
    if extra_headers:
        headers.update(extra_headers)
    head = f"HTTP/1.1 {status}\r\n" + "".join(
        f"{k}: {v}\r\n" for k, v in headers.items()
    ) + "\r\n"
    return head.encode() + body_b


async def read_full_response(reader: asyncio.StreamReader) -> Optional[bytes]:
    """Read one complete HTTP response (Content-Length framed)."""
    head = await read_header_block(reader)
    if head is None:
        return None
    _, headers = parse_head(head)
    n = int(headers.get("content-length", "0") or "0")
    body = await read_body_content_length(reader, n)
    return head + body
