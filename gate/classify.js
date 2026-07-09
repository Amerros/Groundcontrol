// Risk scoring for arbitrary tools on arbitrary systems.
// Returns a 0–100 score with named factors (what executives and auditors read),
// and a level (low / medium / high) that policies match on.

const SECRET_RX = /secret|credential|token|apikey|api_key|password|private_key|keychain/i;
const HIGH_RX = /delete|remove|destroy|drop|purge|terminate|kill|revoke|force|exec|shell|command|deploy|merge|push|transfer|pay|charge|refund|wipe|reset|admin/i;
const WRITE_RX = /write|update|create|patch|insert|upload|send|post|publish|move|rename|copy|edit|set_|add_|append|invite|assign|comment|label/i;
const READ_RX = /^(get|list|read|search|query|describe|fetch|view|stat|head|show|watch|count|find|lookup|browse|download)|_(get|list|read|search|query|fetch|view)$/i;
const PROD_NS_RX = /prod|live|payments|billing|auth/i;

const LEVEL = (score) => (score >= 70 ? "high" : score >= 35 ? "medium" : "low");
const clamp = (n) => Math.max(0, Math.min(100, n));

export function scoreTool(server, tool, args, overrides = {}) {
  const key = `${server}__${tool}`;
  const forced = overrides[key] ?? overrides[tool];
  const factors = [];
  let score = 20;
  const argStr = JSON.stringify(args || {});
  let matched = false;
  if (SECRET_RX.test(tool) || SECRET_RX.test(argStr)) { score += 50; factors.push("touches secrets or credentials (+50)"); matched = true; }
  if (HIGH_RX.test(tool)) { score += 50; factors.push("destructive or irreversible operation (+50)"); matched = true; }
  else if (WRITE_RX.test(tool)) { score += 20; factors.push("writes or modifies state (+20)"); matched = true; }
  if (!matched && READ_RX.test(tool)) { score -= 15; factors.push("read-only operation (−15)"); matched = true; }
  if (!matched) { score += 15; factors.push("unrecognized tool shape — never auto-cleared (+15)"); }
  score = clamp(score);
  if (forced) { factors.push(`operator override → ${forced}`); return { score: forced === "high" ? Math.max(score, 70) : score, level: forced, factors }; }
  return { score, level: LEVEL(score), factors };
}

export function scoreKubectl(verb, ns, reads) {
  const factors = [];
  let score = 20;
  if (verb === "read-secret") { score += 50; factors.push("reads a Kubernetes secret (+50)"); }
  else if (["delete", "exec", "cordon", "drain", "edit", "taint"].includes(verb)) { score += 50; factors.push(`destructive/irreversible verb "${verb}" (+50)`); }
  else if (reads.includes(verb)) { score -= 15; factors.push("read-only verb (−15)"); }
  else { score += 20; factors.push(`state-changing verb "${verb}" (+20)`); }
  if (ns && PROD_NS_RX.test(ns)) { score += 15; factors.push(`targets sensitive namespace "${ns}" (+15)`); }
  score = clamp(score);
  return { score, level: LEVEL(score), factors };
}

// time-context factor, applied by the gateway (score, not level-changing on its own)
export function maintenanceWindowFactor(windowUTC = [2, 5]) {
  const h = new Date().getUTCHours();
  const inside = windowUTC[0] <= h && h < windowUTC[1];
  return inside ? null : `outside maintenance window ${String(windowUTC[0]).padStart(2, "0")}–${String(windowUTC[1]).padStart(2, "0")} UTC (+10)`;
}

// back-compat: level-only classification
export function classifyTool(server, tool, args, overrides = {}) {
  return scoreTool(server, tool, args, overrides).level;
}
