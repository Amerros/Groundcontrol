// Risk scoring for arbitrary tools on arbitrary systems.
// Returns a 0–100 score with NAMED factors (what executives and auditors read),
// and a level (low / medium / high) that policies match on.
//
// The score is built from independent axes so two calls of the *same shape* can
// score very differently by blast radius — the thing that actually bites:
//   • reversibility  — can this be undone? deletes/drops/terminates ≠ edits
//   • money-at-risk  — a budget change $200→$2,000 is not "just another write"
//   • secrets        — reading credentials is always high
//   • blast radius   — a delete with no scope filter hits many records
//   • target         — production / payments / auth namespaces raise the stakes
// Each axis contributes a labelled factor so the queue explains itself.

const SECRET_RX      = /secret|credential|token|apikey|api_key|password|private_key|keychain|ssh_key|access_key/i;
// irreversible: state you cannot get back by re-running the opposite call
const IRREVERSIBLE_RX = /delete|destroy|drop|purge|terminate|wipe|erase|remove|revoke|cancel|kill|expire|deprovision|teardown|truncate/i;
// high-impact but reversible: risky, but you can roll forward/back
const ESCALATED_RX    = /deploy|merge|push|apply|rollout|restart|force|reset|transfer|migrate|promote|rotate|scale|disable|suspend/i;
const WRITE_RX        = /write|update|create|patch|insert|upload|send|post|publish|move|rename|copy|edit|set_|add_|append|invite|assign|comment|label|modify|enable|approve/i;
const READ_RX         = /^(get|list|read|search|query|describe|fetch|view|stat|head|show|watch|count|find|lookup|browse|download|explain)|_(get|list|read|search|query|fetch|view)$/i;
// contexts where a number in the args is money moving or a spend limit changing
const MONEY_CTX_RX    = /charge|refund|payout|payment|invoice|budget|spend|price|amount|transfer|subscription|wire|purchase|order|billing|checkout|fund|balance|limit|cost|quota|topup|top_up|withdraw|deposit/i;
// tools that actually MOVE money (vs. just changing a limit) — treat as irreversible
const MONEY_MOVE_RX   = /charge|refund|payout|transfer|withdraw|wire|disburse|remit|payment|\bpay\b|capture|checkout/i;
const PROD_RX         = /\b(prod|production|live|payments?|billing|auth|master|mainnet)\b/i;

import { scanThreats } from "./threats.js";

const LEVEL = (score) => (score >= 70 ? "high" : score >= 35 ? "medium" : "low");
const clamp = (n) => Math.max(0, Math.min(100, Math.round(n)));
const money = (n) => "$" + Number(n).toLocaleString("en-US", { maximumFractionDigits: 2 });

// Pull the largest plausible monetary magnitude out of the args, but only when
// the tool or an arg key is actually about money. Returns { amount } | null.
function moneyAtRisk(server, tool, args) {
  const keys = Object.keys(args || {});
  const toolIsMoney = MONEY_CTX_RX.test(tool || "");
  if (!toolIsMoney && !keys.some((k) => MONEY_CTX_RX.test(k))) return null;
  const amounts = [];
  const num = (v) => {
    if (typeof v === "number" && isFinite(v)) return v;
    if (typeof v === "string") { const m = v.replace(/[,$\s]/g, "").match(/-?\d+(\.\d+)?/); if (m) return parseFloat(m[0]); }
    return null;
  };
  const scan = (obj, keyIsMoney) => {
    if (obj == null) return;
    if (typeof obj === "object" && !Array.isArray(obj)) {
      for (const [k, v] of Object.entries(obj)) scan(v, keyIsMoney || MONEY_CTX_RX.test(k) || toolIsMoney);
    } else if (Array.isArray(obj)) {
      for (const v of obj) scan(v, keyIsMoney);
    } else if (keyIsMoney) {
      const n = num(obj); if (n != null) amounts.push(Math.abs(n));
    }
  };
  scan(args, toolIsMoney);
  if (!amounts.length) return { amount: null };
  let amt = Math.max(...amounts);
  // Stripe and most payment APIs express amounts in minor units (cents).
  if (server === "stripe" && Number.isInteger(amt) && amt >= 1000) amt = amt / 100;
  return { amount: amt };
}

export function scoreTool(server, tool, args, overrides = {}) {
  const key = `${server}__${tool}`;
  const forced = overrides[key] ?? overrides[tool];
  const factors = [];
  let score = 20;
  const argStr = JSON.stringify(args || {});
  const t = String(tool || "");

  // ---- secrets (always high — floored below) ----
  const secretHit = SECRET_RX.test(t) || SECRET_RX.test(argStr);
  if (secretHit) { score += 50; factors.push("touches secrets or credentials (+50)"); }

  // ---- reversibility (one axis, first match wins) ----
  let irreversible = false;
  if (IRREVERSIBLE_RX.test(t)) { score += 45; factors.push("irreversible — cannot be undone by re-running (+45)"); irreversible = true; }
  else if (MONEY_MOVE_RX.test(t)) { score += 45; factors.push("moves money — effectively irreversible (+45)"); irreversible = true; }
  else if (ESCALATED_RX.test(t)) { score += 30; factors.push("high-impact state change (+30)"); }
  else if (WRITE_RX.test(t)) { score += 18; factors.push("writes or modifies state (+18)"); }
  else if (READ_RX.test(t) && !secretHit) { score -= 15; factors.push("read-only operation (−15)"); }
  else if (!secretHit) { score += 15; factors.push("unrecognized tool shape — never auto-cleared (+15)"); }

  // ---- money at risk ----
  const m = moneyAtRisk(server, tool, args);
  if (m) {
    if (m.amount == null) { score += 15; factors.push("touches money — amount not detected, holding to be safe (+15)"); }
    else {
      const a = m.amount;
      const bump = a >= 10000 ? 40 : a >= 1000 ? 25 : a >= 100 ? 12 : a > 0 ? 4 : 0;
      if (bump) { score += bump; factors.push(`money at risk: ~${money(a)} (+${bump})`); }
    }
  }

  // ---- blast radius: an irreversible op with no scope filter hits many rows ----
  if (irreversible) {
    const scoped = /"?(id|ids|name|where|filter|selector|target|key|path|resource|arn|sha|number)"?\s*[:=]/i.test(argStr);
    const bulk = /"all"\s*:\s*true|\ball\b\s*[:=]\s*true|"\*"|:\s*"\*"/i.test(argStr);
    if (bulk || (!scoped && argStr.replace(/[{}\s"]/g, "").length < 4)) {
      score += 15; factors.push("no scope filter — may affect many records (+15)");
    }
  }

  // ---- sensitive target ----
  if (PROD_RX.test(argStr)) { score += 12; factors.push("targets a production / payments / auth resource (+12)"); }

  // ---- runtime threats: prompt injection / PII smuggled into the arguments ----
  const th = scanThreats(argStr);
  if (th.add) { score += th.add; factors.push(...th.factors); }

  // ---- secrets are never "cheap": floor them into the hold bucket ----
  if (secretHit) score = Math.max(score, 70);

  score = clamp(score);
  if (forced) { factors.push(`operator override → ${forced}`); return { score: forced === "high" ? Math.max(score, 70) : score, level: forced, factors }; }
  return { score, level: LEVEL(score), factors };
}

export function scoreKubectl(verb, ns, reads, argv = []) {
  const factors = [];
  let score = 20;
  const argStr = (argv || []).join(" ");
  if (verb === "read-secret") { score += 50; factors.push("reads a Kubernetes secret (+50)"); }
  else if (["delete", "drain"].includes(verb)) { score += 45; factors.push(`irreversible verb "${verb}" (+45)`); }
  else if (["exec", "cordon", "edit", "taint", "replace"].includes(verb)) { score += 30; factors.push(`high-impact verb "${verb}" (+30)`); }
  else if (reads.includes(verb)) { score -= 15; factors.push("read-only verb (−15)"); }
  else { score += 18; factors.push(`state-changing verb "${verb}" (+18)`); }
  // blast radius: --all / --all-namespaces on a mutating verb
  if (!reads.includes(verb) && /(^|\s)(--all\b|--all-namespaces|-A\b)/.test(" " + argStr)) {
    score += 15; factors.push("targets everything (--all) — wide blast radius (+15)");
  }
  if (ns && PROD_RX.test(ns)) { score += 12; factors.push(`targets sensitive namespace "${ns}" (+12)`); }
  score = clamp(score);
  return { score, level: LEVEL(score), factors };
}

// time-context factor, applied by the gateway (score, not level-changing on its own)
export function maintenanceWindowFactor(windowUTC = [2, 5]) {
  const h = new Date().getUTCHours();
  const inside = windowUTC[0] <= h && h < windowUTC[1];
  return inside ? null : `outside maintenance window ${String(windowUTC[0]).padStart(2, "0")}–${String(windowUTC[1]).padStart(2, "0")} UTC (+10)`;
}

// Expose the money magnitude for policy conditions (e.g. "allow refunds under $100").
export function extractMoney(server, tool, args) {
  const m = moneyAtRisk(server, tool, args);
  return m ? m.amount : null;
}

// back-compat: level-only classification
export function classifyTool(server, tool, args, overrides = {}) {
  return scoreTool(server, tool, args, overrides).level;
}
