# Prototype pollution lab (Node)

A dependency-free Node service (built-in `http` only) demonstrating
server-side **prototype pollution** leading to privilege escalation.

```bash
node server.js &     # :9020
node exploit.js      # reference solution
```

- `POST /merge` deep-merges user JSON into a server config with a recursive
  merge that doesn't guard `__proto__` (the sink).
- `GET /me` builds a brand-new `{name:"guest"}` and reports `isAdmin` — which is
  `false` until the prototype is polluted, then `true` for every object.
- `GET /status` → `{solved}`; `POST /reset` cleans `Object.prototype`.

**Solve:** `POST /merge {"__proto__":{"isAdmin":true}}`, then `GET /me` returns
`isAdmin:true` despite nothing in `/me` ever setting it.

**Remediation:** reject/scrub `__proto__`, `constructor`, `prototype` keys;
use `Object.create(null)` for maps; `Map` instead of plain objects; freeze
`Object.prototype`; validate against a schema; use a safe merge (lodash
`>=4.17.5`, or `structuredClone` + explicit field copy).

References: PortSwigger prototype pollution; OWASP A08:2021.
