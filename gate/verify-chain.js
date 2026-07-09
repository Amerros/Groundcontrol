#!/usr/bin/env node
// Independently verify the tamper-evident audit chain and emit a compliance report.
// Usage: node verify-chain.js [--report compliance-report.md]
import "dotenv/config";
import { writeFileSync } from "node:fs";
import { createClient } from "@supabase/supabase-js";
import { GENESIS, verifyChain } from "./chain.js";

const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });

const events = [];
for (let from = 0; ; from += 1000) {
  const { data, error } = await db.from("audit_events").select("*").order("seq").range(from, from + 999);
  if (error) { console.error("fetch failed:", error.message); process.exit(1); }
  events.push(...data);
  if (data.length < 1000) break;
}
// One chain per org — verify each independently.
const byOrg = new Map();
for (const e of events) { const k = e.org_id ?? "(none)"; (byOrg.get(k) ?? byOrg.set(k, []).get(k)).push(e); }
let allOk = true, total = 0;
for (const [org, evs] of byOrg) {
  const res = verifyChain(evs);
  total += evs.length;
  if (!res.ok) { console.error(`✗ org ${org}: CHAIN BROKEN at seq ${res.brokenAt}: ${res.why}`); allOk = false; }
  else console.log(`✓ org ${org}: intact — ${res.length} events, head ${res.head.slice(0, 16)}…`);
}
if (!allOk) process.exit(2);
console.log(`✓ all ${byOrg.size} org chain(s) intact — ${total} events total, genesis "${GENESIS}"`);

const { data: actions } = await db.from("actions").select("agent_id,verdict,risk,actor,server,latency_ms");
const by = (arr, k) => arr.reduce((m, x) => (m[x[k] ?? "—"] = (m[x[k] ?? "—"] ?? 0) + 1, m), {});
const human = actions.filter((a) => a.actor === "human").length;
const lat = actions.filter((a) => a.latency_ms).map((a) => a.latency_ms);

const md = `# GroundControl compliance report
Generated ${new Date().toISOString()} — audit chain **intact** across ${byOrg.size} org(s), ${total} events total.

| | |
|---|---|
| Total recorded actions | ${actions.length} |
| Human decisions | ${human} |
| Verdicts | ${Object.entries(by(actions, "verdict")).map(([k, v]) => `${k}: ${v}`).join(" · ")} |
| Risk mix | ${Object.entries(by(actions, "risk")).map(([k, v]) => `${k}: ${v}`).join(" · ")} |
| Systems touched | ${Object.entries(by(actions, "server")).map(([k, v]) => `${k}: ${v}`).join(" · ")} |
| By agent | ${Object.entries(by(actions, "agent_id")).map(([k, v]) => `${k}: ${v}`).join(" · ")} |
| Median gate latency | ${lat.length ? lat.sort((a, b) => a - b)[Math.floor(lat.length / 2)] + " ms" : "—"} |

Every row above is backed by a SHA-256 hash-chained event; re-run \`node verify-chain.js\` to re-prove integrity.
`;
const out = process.argv.includes("--report") ? process.argv[process.argv.indexOf("--report") + 1] : "compliance-report.md";
writeFileSync(out, md);
console.log(`report written → ${out}`);
