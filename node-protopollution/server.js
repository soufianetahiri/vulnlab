/*
 * Lab: Prototype pollution (Node) -> privilege escalation gadget.
 *
 * Domain: Prototype Pollution | OWASP A08:2021 (integrity) / A01 (access control)
 * Difficulty: Expert
 *
 * The account-settings endpoint deep-merges user-supplied JSON into a config
 * object with a recursive merge that does NOT guard the special key
 * "__proto__". Merging {"__proto__": {"isAdmin": true}} therefore writes to
 * Object.prototype, so EVERY object in the process - including a freshly
 * created, empty user object - suddenly inherits isAdmin === true.
 *
 * Dependency-free: Node's built-in http only, so it runs with `node server.js`
 * and no npm install.
 */
const http = require("http");

const PORT = process.env.PORT || 9020;

// server-side config the settings page merges into
const config = { theme: "light", notifications: { email: true } };

let solved = false;

// --- VULNERABLE recursive merge: no __proto__ / constructor guard ----------
function merge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === "object") {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => resolve(data));
  });
}

function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  // Permissive CORS so the NimbusMart training UI can drive this lab from the
  // browser. Real prototype-pollution sinks are usually same-origin JSON APIs.
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }
  const url = req.url.split("?")[0];

  if (req.method === "POST" && url === "/merge") {
    let incoming;
    try {
      incoming = JSON.parse(await readBody(req));
    } catch (e) {
      return send(res, 400, { error: "invalid json" });
    }
    // deep-merge user settings into the server config (the sink)
    merge(config, incoming);
    return send(res, 200, { ok: true, config });
  }

  if (req.method === "GET" && url === "/me") {
    // a brand-new, unprivileged user object - note: NOTHING sets isAdmin here
    const user = { name: "guest" };
    const isAdmin = user.isAdmin === true; // inherited iff prototype polluted
    if (isAdmin) solved = true;
    return send(res, 200, { name: user.name, isAdmin });
  }

  if (req.method === "GET" && url === "/status") {
    return send(res, 200, { slug: "prototype-pollution-node", solved });
  }

  if (req.method === "POST" && url === "/reset") {
    // clean the polluted prototype so the lab can be re-run
    delete Object.prototype.isAdmin;
    solved = false;
    return send(res, 200, { reset: true });
  }

  send(res, 404, { error: "not found" });
});

server.listen(PORT, () => {
  console.log(`[protopollution] listening on :${PORT} (POST /merge, GET /me, /status)`);
});
