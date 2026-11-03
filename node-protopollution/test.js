/*
 * Regression test: spawn the server, run the exploit, assert it solves.
 *   node test.js   (exit 0 = pass)
 */
const { spawn } = require("child_process");
const assert = require("assert");

const srv = spawn("node", ["server.js"], { cwd: __dirname });
srv.stdout.on("data", () => {});

setTimeout(() => {
  const ex = spawn("node", ["exploit.js"], { cwd: __dirname });
  let out = "";
  ex.stdout.on("data", (c) => (out += c));
  ex.on("exit", (code) => {
    srv.kill();
    try {
      assert.strictEqual(code, 0, "exploit did not report success");
      assert.ok(/SOLVED/.test(out), "exploit output missing SOLVED");
      console.log("PASS prototype-pollution-node");
      process.exit(0);
    } catch (e) {
      console.error("FAIL:", e.message);
      process.exit(1);
    }
  });
}, 800);
