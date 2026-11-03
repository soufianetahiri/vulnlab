"""
UI helper for the browser console.

Browsers cannot set a Host header or send malformed HTTP framing, which several
labs require. This relay lets the dashboard exercise those surfaces by making
the request server-side. It is hard-restricted to the loopback lab services, so
it is not a general-purpose proxy.

(This does not make any lab easier: the vulnerable endpoint still receives the
same request it would from curl/Burp.)
"""
from __future__ import annotations

import socket
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Body, HTTPException

router = APIRouter(prefix="/api/ui", tags=["ui-helper"])

_ALLOWED_HOSTS = {"127.0.0.1", "localhost", "backend", "proxy", "desync", "protopollution"}
# (host, port) pairs the console may reach. Inside compose these are service
# names; 127.0.0.1 is accepted for running the backend outside Docker.
_ALLOWED_TARGETS = {
    ("127.0.0.1", 8080), ("localhost", 8080),
    ("127.0.0.1", 8000), ("localhost", 8000),
    ("backend", 8000), ("proxy", 80),
    ("127.0.0.1", 9000), ("localhost", 9000), ("127.0.0.1", 9010),
    ("127.0.0.1", 9020), ("localhost", 9010), ("localhost", 9020),
    ("desync", 9000), ("desync", 9010),
    ("protopollution", 9020),
}


@router.post("/relay")
def relay(payload: dict = Body(...)):
    url = str(payload.get("url", ""))
    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.hostname not in _ALLOWED_HOSTS or (parsed.hostname, port) not in _ALLOWED_TARGETS:
        raise HTTPException(
            400,
            "relay is limited to the local lab services "
            "(backend, proxy, desync :9000/:9010, protopollution :9020)",
        )

    method = str(payload.get("method", "GET")).upper()
    headers = {str(k): str(v) for k, v in (payload.get("headers") or {}).items()}
    body = payload.get("body")
    if isinstance(body, (dict, list)):
        body = __import__("json").dumps(body)

    if payload.get("raw"):
        # Raw socket mode exists for the CL.TE smuggling lab on :9000.
        if port != 9000:
            raise HTTPException(400, "raw mode is limited to the smuggling front-end (:9000)")
        data = (body or "").encode("latin1", errors="replace")
        try:
            with socket.create_connection((parsed.hostname, port), timeout=5) as sock:
                sock.sendall(data)
                sock.settimeout(2.0)
                chunks = []
                while True:
                    try:
                        chunk = sock.recv(8192)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
        except OSError as exc:
            raise HTTPException(502, f"raw relay failed: {exc}")
        return {"raw": b"".join(chunks).decode("latin1", errors="replace")}

    try:
        with httpx.Client(timeout=10, follow_redirects=False) as client:
            response = client.request(method, url, headers=headers, content=body)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"relay failed: {exc}")

    return {
        "status": response.status_code,
        "headers": dict(response.headers),
        "body": response.text,
    }
