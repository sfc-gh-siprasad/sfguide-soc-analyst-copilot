// Parity test: the hosted example's ranking must match the Python app.
//   python scripts/build_try_data.py && node docs/try/test_score.js
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ctx = { window: {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, "data.js"), "utf8"), ctx);
const D = ctx.window.SOC_DATA;
const S = require("./score.js");

const ranked = S.rank(D.alerts);
const ok = JSON.stringify(ranked.map(a => a.alert_id)) === JSON.stringify(D.check.order);
console.log((ok ? "ok   " : "FAIL ") + "queue order (" + ranked.length + " open alerts)");
const bands = ranked.every(a => a.priority === S.band(a.score));
console.log((bands ? "ok   " : "FAIL ") + "priority bands");
process.exit(ok && bands ? 0 : 1);
