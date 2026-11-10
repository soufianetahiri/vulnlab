# VULNLAB — intentionally vulnerable web-security training platform

A deliberately insecure **"NimbusMart"** storefront for graduate-level
web-security training, pentest practice, and application-security research.
Inspired by OWASP Juice Shop, DVWA, WebGoat, crAPI, and the PortSwigger Web
Security Academy — but with its own architecture, business context, and
original challenges.

> ⚠️ **Every endpoint under `/lab` is vulnerable by design.** Run this only in
> an isolated environment (the provided Docker network / a throwaway VM). Never
> deploy it on a shared or public network, and never point it at real data. The
> backend refuses to start unless `I_UNDERSTAND_THIS_IS_VULNERABLE=yes`.

This is **one self-contained project**: a single `docker compose up` starts the
database, cache, API, reverse proxy, and the two out-of-band lab services. No
separate repos, no manual setup, no host-side dependencies beyond Docker.

It ships with a **real NimbusMart storefront UI** (`/ui/`), not just a JSON API:
product pages, sign-in, customer orders, a searchable lab catalogue, and a
per-lab workspace with the brief, progressive hints, live solve state, and an
interactive console (forms, raw HTTP, GraphQL, XXE uploads, header relays).

## What you get

**31 labs** across injection, access control, authentication, SSRF, XSS,
CSRF, clickjacking, open redirects, business logic, deserialization, race
conditions, HTTP request smuggling, and cache attacks.
Each lab implements the same 10-part contract (scenario, entrypoint, objective,
starting point, implementation, success condition, progressive hints,
explanation, remediation, references) and can be **enabled, disabled, and reset
independently** at runtime.

| slug | domain | level | runs on |
|------|--------|-------|---------|
| `sqli-login-bypass` | SQL Injection | Intermediate | backend |
| `stored-xss-reviews` | XSS | Intermediate | backend |
| `cors-origin-reflection` | CORS | Intermediate | backend |
| `idor-orders` | Access Control / BOLA | Advanced | backend |
| `ssrf-webhook` | SSRF | Advanced | backend |
| `cmdi-report-export` | OS Command Injection | Advanced | backend |
| `nosqli-login` | NoSQL Injection | Advanced | backend |
| `xxe-invoice-import` | XXE | Advanced | backend |
| `mass-assignment-profile` | Mass Assignment | Advanced | backend |
| `graphql-api` | GraphQL / API Testing | Advanced | backend |
| `host-header-reset` | Host Header Attacks | Advanced | backend |
| `jwt-alg-none` | JWT algorithm confusion | Expert | backend |
| `ssti-notifications` | SSTI → RCE | Expert | backend |
| `insecure-deser-cart` | Insecure Deserialization | Expert | backend |
| `logic-coupon-race` | Race Conditions / TOCTOU | Research | backend |
| `path-traversal-invoice` | Path Traversal | Intermediate | backend |
| `open-redirect-sso` | Open Redirect | Intermediate | backend |
| `csrf-email-change` | CSRF | Intermediate | backend |
| `clickjacking-frame` | Clickjacking | Intermediate | backend |
| `otp-bruteforce` | Broken Authentication | Advanced | backend |
| `jwt-weak-secret` | JWT weak-secret cracking | Advanced | backend |
| `api-version-bypass` | Broken Access Control | Advanced | backend |
| `ssrf-filter-bypass` | SSRF blocklist bypass | Advanced | backend |
| `weak-reset-token` | Predictable reset token | Advanced | backend |
| `price-manipulation-checkout` | Business Logic | Expert | backend |
| `graphql-mutation-authz` | GraphQL mutation authz | Expert | backend |
| `blind-sqli-extraction` | Blind SQL Injection | Expert | backend |
| `http-request-smuggling-clte` | HTTP Request Smuggling | Research | desync rig |
| `web-cache-poisoning` | Web Cache Poisoning | Expert | desync rig |
| `web-cache-deception` | Web Cache Deception | Expert | desync rig |
| `prototype-pollution-node` | Prototype Pollution | Expert | Node service |

Each lab page in the UI includes a tailored console — sign-in forms, order
lookups, a JWT forger, XML/GraphQL editors, a raw-socket smuggling console,
a cache-poisoning runner, a concurrent coupon burst, and more — so you can
practise in the browser and still reproduce everything with curl/Burp.

## Architecture

```
                 browser / Burp / curl
                          │
              ┌───────────┴────────────┐
              │  nimbusmart (nginx)         │  127.0.0.1:8080
              │  /  /api  /lab  /ui    │
              └───────────┬────────────┘
                          │
              ┌───────────┴────────────┐
              │  backend (FastAPI)     │  control plane + 27 in-process labs
              │  /ui storefront + labs │
              └───────┬──────────┬─────┘
                      │          │
          ┌───────────┴──┐   ┌───┴─────────┐
          │ db (Postgres)│   │ cache(Redis)│  internal lab network only
          └──────────────┘   └─────────────┘

  out-of-band lab surfaces (raw HTTP / Node runtime, published on loopback):
    desync rig         127.0.0.1:9000  request smuggling (CL.TE)
                       127.0.0.1:9010  cache poisoning / cache deception
    protopollution     127.0.0.1:9020  Node prototype pollution
```

The smuggling and cache labs need mismatched HTTP parsers, and prototype
pollution needs a JavaScript runtime, so those run as real separate services
instead of being faked inside a single FastAPI handler. Both are part of this
same compose stack.

## Project layout

```
.
├── docker-compose.yml        # the whole stack (6 services, one command)
├── .env.example              # copy to .env (start scripts do this for you)
├── start.ps1 / start.sh      # build, start, wait for health, print URLs
├── stop.ps1  / stop.sh       # stop (optionally delete data)
├── verify.ps1/ verify.sh     # run every reference solution
├── Makefile                  # convenience targets for Linux/macOS
├── nginx/nginx.conf          # edge proxy (deliberately header-naive)
├── backend/                  # FastAPI control plane + in-process labs
│   ├── app/
│   │   ├── api/              # /api catalog, hints, lifecycle, auth, storefront
│   │   ├── core/             # config, db, auth, safety gate, lab manager
│   │   ├── labs/             # one module per lab, self-registering
│   │   └── main.py           # app entrypoint
│   ├── static/               # NimbusMart UI (index.html, app.js, styles.css)
│   └── tests/                # registry contract + exploit reference solutions
├── desync/                   # request-smuggling + cache-poisoning rig
└── node-protopollution/      # Node prototype-pollution lab
```

## Quick start

Requirements: Docker with the Compose v2 plugin (`docker compose version`).
Nothing else — Python, Node, Postgres, and Redis all run in containers.

### Windows (PowerShell)

```powershell
.\start.ps1
```

### macOS / Linux

```bash
chmod +x start.sh stop.sh verify.sh
./start.sh
```

### Plain Docker Compose

```bash
cp .env.example .env
docker compose up --build -d
```

The stack is ready when <http://127.0.0.1:8080/healthz> returns `{"ok":true}`.
Open the storefront at <http://127.0.0.1:8080/> (redirects to `/ui/`).

If port 8080 is already in use on your machine, set a different host port in
`.env` before starting — everything (scripts and printed URLs) follows it:

```bash
VULNLAB_PORT=8090
```

### Entry points

| what | URL |
|------|-----|
| NimbusMart storefront / labs | <http://127.0.0.1:8080/ui/> |
| Lab catalogue (JSON) | <http://127.0.0.1:8080/api/labs> |
| Storefront products (JSON) | <http://127.0.0.1:8080/api/storefront/products> |
| OpenAPI / Swagger | <http://127.0.0.1:8080/docs> |
| Request smuggling rig | `127.0.0.1:9000` |
| Cache poisoning / deception | `127.0.0.1:9010` |
| Prototype pollution (Node) | `127.0.0.1:9020` |
| Postgres / Redis | **not published** — internal lab network only |

## Control-plane API

```
GET  /api/labs                     catalogue + solve state
GET  /api/labs/{slug}              full 10-part metadata
GET  /api/labs/{slug}/hint/{n}     reveal hint n (progressive)
GET  /api/labs/{slug}/status       enabled / solved
POST /api/labs/{slug}/enable|disable|reset
POST /api/labs/reset-all
POST /api/auth/login               issue a JWT for labs that need an identity
GET  /api/storefront/products      storefront catalogue (safe, public)
GET  /api/storefront/orders        caller-scoped orders (Bearer token)
POST /api/ui/relay                 loopback-only helper for header/raw-HTTP labs
```

`/api/ui/relay` exists only because browsers cannot set a `Host` header or send
malformed HTTP framing. It is restricted to the compose service names and the
local lab ports, so it is not a general proxy.

Solve detection is server-side: each lab reports `solved: true` once its
success condition is observed, so a scoreboard needs no learner self-report.
Lock the `/api/*` control plane down (separate host / auth) in a classroom so
students can't read the answer key.

Reset one lab, or the whole catalogue, between cohorts:

```bash
curl -X POST http://127.0.0.1:8080/api/labs/sqli-login-bypass/reset
curl -X POST http://127.0.0.1:8080/api/labs/reset-all
```

## Verify the build

Run every reference solution (these double as the answer key and as regression
tests for the vulnerabilities):

```powershell
.\verify.ps1          # Windows
```

```bash
./verify.sh           # macOS / Linux
# or: make verify
```

That executes:

1. `pytest` in the backend — registry contract + all exploit tests.
2. the desync self-check — smuggling, cache poisoning, cache deception.
3. the Node exploit — prototype-pollution privilege escalation.

Framework-only tests need no database:

```bash
cd backend
python -m pytest tests/test_registry.py
```

## Managing the stack

| task | command |
|------|---------|
| Start / rebuild | `./start.sh` (or `.\start.ps1`) |
| Follow logs | `docker compose logs -f` |
| Service status | `docker compose ps` |
| Shell in backend | `docker compose exec backend sh` |
| Stop, keep data | `./stop.sh` |
| Stop, delete lab data | `./stop.sh --volumes` (`.\stop.ps1 -Volumes`) |
| Full rebuild | `docker compose build --no-cache && docker compose up -d` |

If you change `.env`, restart with `docker compose up -d` (Postgres only reads
`POSTGRES_*` on first initialisation of the volume; use `--volumes` to reset).

## Adding a lab

A lab is one module in `backend/app/labs/` that subclasses `Lab`, fills in the
10-part `LabMeta`, builds its router, and calls `register(...)`. Import it from
`backend/app/labs/__init__.py` and it appears in the catalogue, dashboard, and
lifecycle controls automatically. See [`ADDING_LABS.md`](ADDING_LABS.md).

For a bespoke UI console, add an entry to the `consoles` map in
`backend/static/app.js` keyed by the lab slug; labs without one still get the
brief, hints and endpoint list.

External-surface labs (raw HTTP / another runtime) follow the pattern in
`desync_catalog.py` / `protopollution_catalog.py`: metadata in the backend, the
vulnerable server as its own compose service, and a reference exploit under
that service's directory.

## Safety model

- Loopback-only published ports (`127.0.0.1`); DB and Redis never leave the
  internal Docker network.
- The UI's `/api/ui/relay` helper is restricted to the compose services and the
  local lab ports; it cannot reach arbitrary hosts.
- Hard boot gate (`I_UNDERSTAND_THIS_IS_VULNERABLE=yes`) plus a production-URL
  warning in `backend/app/core/safety.py`.
- Containers run as non-root; the vulnerabilities are at the app layer.
- The SSRF lab's metadata target is **mocked in-process** — it never probes a
  real network from your host.
- Reset endpoints restore pristine state between cohorts.
- `.env` is git-ignored; only `.env.example` is committed.

## Troubleshooting

**Port already in use** - 8080, 9000, 9010, or 9020 is taken. Set
`VULNLAB_PORT` in `.env` to move the web entrypoint (default 8080). For the
out-of-band services, change the host side of the relevant `ports:` mapping in
`docker-compose.yml` (and the URLs in `desync_catalog.py` /
`protopollution_catalog.py` if you change 9000/9010/9020).

**Backend exits immediately** — check `docker compose logs backend`; the usual
cause is a missing `I_UNDERSTAND_THIS_IS_VULNERABLE=yes` in `.env`.

**Dashboard shows labs but requests fail** — wait for the health check; the
proxy starts only after the backend is healthy. `docker compose ps` should show
all six services as running.

**Linux: permission denied running scripts** — `chmod +x start.sh stop.sh verify.sh`.

## License / use

For education and authorized security testing only. You are responsible for
keeping it isolated.
