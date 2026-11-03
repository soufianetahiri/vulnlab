"""Central configuration. Values come from env (see .env.example)."""
from __future__ import annotations

import os


class Settings:
    # --- infrastructure ----------------------------------------------------
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL", "postgresql://vuln:vuln@db:5432/vulnlab"
    )
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://cache:6379/0")

    # --- intentionally-weak knobs (that is the point of the platform) ------
    # A deliberately weak, STATIC signing secret so JWT labs are solvable.
    JWT_SECRET: str = os.getenv("JWT_SECRET", "night-owl")  # weak on purpose
    JWT_ALG: str = os.getenv("JWT_ALG", "HS256")

    # --- safety rails ------------------------------------------------------
    # The platform refuses to boot unless the operator acknowledges that this
    # is a deliberately vulnerable app that must never touch production. See
    # core/safety.py. This mirrors DVWA/Juice Shop "this is insecure" gating.
    UNSAFE_ACK: bool = os.getenv("I_UNDERSTAND_THIS_IS_VULNERABLE", "") == "yes"

    # Bind host. Default to loopback so a careless `docker run` without a
    # compose network does not expose the app on all interfaces.
    BIND_HOST: str = os.getenv("BIND_HOST", "127.0.0.1")
    BIND_PORT: int = int(os.getenv("BIND_PORT", "8000"))

    ENV: str = os.getenv("ENV", "lab")


settings = Settings()
