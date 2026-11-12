"""
Lab: XML External Entity (XXE) - invoice import.

Domain: XXE | OWASP A05:2021 Security Misconfiguration
Difficulty: Advanced (+ blind/OOB variant)

A B2B invoice-import endpoint parses uploaded XML with a parser that resolves
external entities and loads DTDs. An attacker declares a SYSTEM entity pointing
at a local file and has its contents expanded into the response.
"""
from __future__ import annotations

import os

from fastapi import Body
from fastapi.responses import JSONResponse
from lxml import etree

from .base import Difficulty, Hint, Lab, LabMeta, register

FLAG = "FLAG{xxe_invoice_import_b5cf1d}"

_SECRET_PATH = "/tmp/xxe_secret"
_SECRET = "XXE-SECRET-9f21ac: internal invoicing service key"


class XxeInvoiceLab(Lab):
    meta = LabMeta(
        slug="xxe-invoice-import",
        title="Invoice importer that resolves external entities",
        domain="XXE",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "Wholesale partners import invoices as XML. The parser is the "
            "default-configured one a developer reached for years ago."
        ),
        objective="Read the local file /tmp/xxe_secret through the XML parser.",
        starting_point="POST /lab/xxe-invoice-import/import  (text/xml body)",
        success_condition="The parsed response reflects the secret file contents.",
        explanation=(
            "With DTD loading and entity resolution enabled, a document can "
            "declare `<!ENTITY x SYSTEM \"file:///...\">` and reference `&x;`, "
            "causing the parser to read and inline local files. Over HTTP/FTP "
            "SYSTEM ids it becomes SSRF; blind variants exfiltrate via an "
            "external DTD (OOB)."
        ),
        remediation=(
            "Disable DTDs and external entity resolution in the parser "
            "(`resolve_entities=False`, `no_network=True`, `load_dtd=False`); "
            "prefer a hardened/defused XML library; or accept JSON instead."
        ),
        references=[
            "https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing",
            "https://portswigger.net/web-security/xxe",
        ],
        hints=[
            Hint(1, "The body is parsed as XML. Can you declare a DOCTYPE?"),
            Hint(2, "Declare a SYSTEM entity and reference it in an element."),
            Hint(3, '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///tmp/xxe_secret">]> then &x;'),
        ],
        owasp_categories=["A05:2021-Security Misconfiguration"],
        entrypoints=["POST /lab/xxe-invoice-import/import"],
    )

    def build(self) -> None:
        @self.router.post("/import")
        async def import_invoice(body: bytes = Body(..., media_type="application/xml")):
            try:
                # --- VULNERABLE: entity resolution + DTD loading enabled ----
                parser = etree.XMLParser(
                    resolve_entities=True, load_dtd=True, no_network=True
                )
                root = etree.fromstring(body, parser)
                text = etree.tostring(root, encoding="unicode", method="text")
            except Exception as e:
                return JSONResponse(status_code=400, content={"error": str(e)})

            if _SECRET.split(":")[0] in text:
                self.mark_solved()
            return {"parsed_text": text}

        self.install_flag_submit(FLAG)

    def seed(self, db) -> None:
        if not os.path.exists(_SECRET_PATH):
            with open(_SECRET_PATH, "w") as fh:
                fh.write(_SECRET)

    def teardown(self, db) -> None:
        return None


register(XxeInvoiceLab)
