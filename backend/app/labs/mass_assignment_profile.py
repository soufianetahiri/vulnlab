"""
Lab: Mass assignment - profile update binds the whole request body.

Domain: Access Control / API | OWASP A01:2021 / API6:2023 (mass assignment)
Difficulty: Advanced

The "edit profile" endpoint updates the user row from every key in the JSON
body. The UI only ever sends username/email, but nothing stops a client from
including `role` or `tenant_id`, so a customer can promote themselves.
"""
from __future__ import annotations

from fastapi import Body, Depends
from fastapi.responses import JSONResponse

from .base import Difficulty, Hint, Lab, LabMeta, register
from ..core.auth import current_identity
from ..core.db import get_cursor

FLAG = "FLAG{mass_assignment_profile_4af979}"

# The real columns on users; the handler "trusts" any of these from the body.
# (Restricting to real column names keeps this lab about mass assignment, not
#  SQL injection - that weakness has its own lab.)
_BINDABLE = {"username", "email", "role", "tenant_id"}


class MassAssignmentLab(Lab):
    meta = LabMeta(
        slug="mass-assignment-profile",
        title="Profile update that binds every field you send",
        domain="Access Control",
        difficulty=Difficulty.ADVANCED,
        scenario=(
            "Customers edit their display name and email on the account page. "
            "The backend saves the profile by binding the request body to the "
            "user record."
        ),
        objective="As a customer, escalate your own account to role=admin.",
        starting_point="PATCH /lab/mass-assignment-profile/profile  (Bearer token)",
        success_condition="Your user's role becomes 'admin' after the update.",
        explanation=(
            "Binding request data to a persistence object without an allow-list "
            "lets clients set fields the UI never exposes - here the "
            "authorization-bearing `role` column. Also called autobinding / "
            "object injection; the API equivalent is API6:2023."
        ),
        remediation=(
            "Bind only an explicit allow-list of user-editable fields to a DTO; "
            "never let privilege/tenant fields be set from the request. Separate "
            "read and write models; review ORM auto-bind defaults."
        ),
        references=[
            "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
            "https://owasp.org/API-Security/editions/2023/en/0xa6-mass-assignment/",
        ],
        hints=[
            Hint(1, "Which fields does the form submit vs which columns exist?"),
            Hint(2, "Add a field the UI never sends."),
            Hint(3, "Include \"role\": \"admin\" in the PATCH body."),
        ],
        owasp_categories=["A01:2021-Broken Access Control", "API6:2023-Mass Assignment"],
        entrypoints=["PATCH /lab/mass-assignment-profile/profile"],
    )

    def build(self) -> None:
        @self.router.patch("/profile")
        def update_profile(payload: dict = Body(...), ident: dict = Depends(current_identity)):
            # --- VULNERABLE: bind every provided field (no allow-list) ------
            fields = {k: v for k, v in payload.items() if k in _BINDABLE}
            if not fields:
                return JSONResponse(status_code=400, content={"error": "no updatable fields"})
            set_clause = ", ".join(f"{k} = %s" for k in fields)  # keys are column-safe
            params = list(fields.values()) + [ident["uid"]]
            with get_cursor() as cur:
                cur.execute(
                    f"UPDATE users SET {set_clause} WHERE id = %s RETURNING username, role, tenant_id",
                    params,
                )
                row = cur.fetchone()

            if row and row["role"] == "admin" and ident.get("role") != "admin":
                self.mark_solved()
            return {"updated": row}

        self.install_flag_submit(FLAG)

    def teardown(self, db) -> None:
        # restore seeded roles so the lab resets to pristine
        with db.cursor() as cur:
            cur.execute("UPDATE users SET role='admin' WHERE username='admin'")
            cur.execute("UPDATE users SET role='customer' WHERE username <> 'admin'")


register(MassAssignmentLab)
