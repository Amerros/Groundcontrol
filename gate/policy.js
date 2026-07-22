// Ephor policy engine — first enabled match decides, trust gate can promote hold→allow.

export const READS = ["get", "list", "describe", "logs", "top", "explain", "api-resources", "version", "config"];

export function riskOf(verb) {
  if (READS.includes(verb)) return "low";
  if (["scale", "patch", "rollout", "apply", "annotate", "label", "create", "expose", "set"].includes(verb)) return "medium";
  return "high"; // delete, exec, cordon, drain, edit, taint, read-secret, unknown…
}

// kubectl argv → { verb, ns, isSecretRead }
export function classify(argv) {
  const verb = argv[0] || "unknown";
  let ns = null;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "-n" || argv[i] === "--namespace") ns = argv[i + 1] || null;
    if (argv[i].startsWith("--namespace=")) ns = argv[i].split("=")[1];
  }
  const isSecretRead = READS.includes(verb) && argv.some(a => a === "secret" || a === "secrets" || a.startsWith("secret/") || a.startsWith("secrets/"));
  return { verb: isSecretRead ? "read-secret" : verb, ns, isSecretRead };
}

// v2: generic evaluation — any server/tool, kubectl verbs still honored.
const glob = (pat, s) => new RegExp("^" + pat.split("*").map(x => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$", "i").test(s);

// Attribute conditions (ABAC-lite) — a policy with `conditions` only matches when
// they ALSO pass, so you can express "allow refunds under $100", "deny writes to
// prod namespaces", "auto-clear only below risk 50", "changes only 02–05 UTC".
// ctx = { amount, score, args }. Returns true when the condition is satisfied.
function condMatch(cond, ctx, trace, pname) {
  if (!cond || typeof cond !== "object") return true;
  const fail = (msg) => { trace.push(`   ↳ ${pname} condition failed: ${msg}`); return false; };
  if (cond.max_amount != null && !(ctx.amount != null && ctx.amount <= cond.max_amount)) return fail(`amount ${ctx.amount ?? "unknown"} not ≤ ${cond.max_amount}`);
  if (cond.min_amount != null && !(ctx.amount != null && ctx.amount >= cond.min_amount)) return fail(`amount ${ctx.amount ?? "unknown"} not ≥ ${cond.min_amount}`);
  if (cond.risk_at_most != null && !(ctx.score != null && ctx.score <= cond.risk_at_most)) return fail(`risk ${ctx.score ?? "?"} not ≤ ${cond.risk_at_most}`);
  if (cond.risk_at_least != null && !(ctx.score != null && ctx.score >= cond.risk_at_least)) return fail(`risk ${ctx.score ?? "?"} not ≥ ${cond.risk_at_least}`);
  if (cond.arg_equals && typeof cond.arg_equals === "object") {
    for (const [k, val] of Object.entries(cond.arg_equals)) if (String(ctx.args?.[k]) !== String(val)) return fail(`arg "${k}" ≠ ${val}`);
  }
  if (cond.arg_matches && typeof cond.arg_matches === "object") {
    for (const [k, pat] of Object.entries(cond.arg_matches)) {
      try { if (!new RegExp(pat, "i").test(String(ctx.args?.[k] ?? ""))) return fail(`arg "${k}" !~ /${pat}/`); }
      catch { return fail(`invalid regex for "${k}"`); }
    }
  }
  if (Array.isArray(cond.time_utc) && cond.time_utc.length === 2) {
    const h = new Date().getUTCHours(); const [a, b] = cond.time_utc;
    const inside = a <= b ? (h >= a && h < b) : (h >= a || h < b);
    if (!inside) return fail(`outside ${a}–${b} UTC`);
  }
  return true;
}

export function evaluateV2({ server, tool, verb, ns, risk, score, amount, args }, agent, policies, controls) {
  const ctx = { amount: amount ?? null, score: score ?? null, args: args || {} };
  if (controls?.frozen) {
    return { effect: "deny", policyName: "GLOBAL FREEZE", trace: ["kill switch — all agent actions are frozen → DENY"] };
  }
  if (agent.status === "revoked") {
    return { effect: "deny", policyName: "Agent revoked", trace: [`identity gate — ${agent.id} is revoked → DENY`] };
  }
  if (agent.status === "suspended") {
    return { effect: "deny", policyName: "Agent suspended", trace: [`gate — ${agent.id} is suspended → DENY`] };
  }
  if (agent.trust === "read-only" && risk !== "low") {
    return { effect: "deny", policyName: "Trust level: read-only", trace: [`trust gate — ${agent.id} is read-only, risk ${risk} → DENY`] };
  }
  const trace = [];
  const ordered = [...policies].sort((a, b) => a.ord - b.ord);
  for (const p of ordered) {
    if (!p.enabled) { trace.push(`${p.ord} ${p.name} — disabled, skipped`); continue; }
    const hitA = !p.agents || p.agents.includes(agent.id);
    const hitS = !p.servers || p.servers.some(s => glob(s, server || ""));
    const hitT = !p.tools || p.tools.some(t => glob(t, tool || ""));
    const hitV = !p.verbs || (verb != null && p.verbs.includes(verb));
    const hitR = !p.risks || p.risks.includes(risk);
    const hitN = p.ns_mode === "own" ? (ns != null && ns === agent.ns) : true;
    if (hitA && hitS && hitT && hitV && hitR && hitN) {
      if (p.conditions && !condMatch(p.conditions, ctx, trace, p.name)) { trace.push(`${p.ord} ${p.name} — filters matched, condition not met → skipped`); continue; }
      trace.push(`${p.ord} ${p.name} — MATCH → ${p.effect.toUpperCase()}`);
      let effect = p.effect;
      if (effect === "hold" && agent.trust === "autonomous" && risk !== "high") {
        effect = "allow";
        trace.push(`trust gate — ${agent.id} is autonomous, risk ${risk} → auto-clear`);
      }
      return { effect, policyName: p.name, trace };
    }
    trace.push(`${p.ord} ${p.name} — no match`);
  }
  trace.push("no policy matched → HOLD (fail-safe)");
  return { effect: "hold", policyName: "Fail-safe default", trace };
}

export function evaluate({ verb, ns, risk }, agent, policies) {
  const trace = [];
  if (agent.status === "suspended") {
    return { effect: "deny", policyName: "Agent suspended", trace: [`gate — ${agent.id} is suspended → DENY`] };
  }
  if (agent.trust === "read-only" && !READS.includes(verb)) {
    return { effect: "deny", policyName: "Trust level: read-only", trace: [`trust gate — ${agent.id} is read-only → DENY`] };
  }
  const ordered = [...policies].sort((a, b) => a.ord - b.ord);
  for (const p of ordered) {
    if (!p.enabled) { trace.push(`${p.ord} ${p.name} — disabled, skipped`); continue; }
    const hitA = !p.agents || p.agents.includes(agent.id);
    const hitV = !p.verbs || p.verbs.includes(verb);
    const hitN = p.ns_mode === "own" ? ns === agent.ns : true;
    if (hitA && hitV && hitN) {
      trace.push(`${p.ord} ${p.name} — MATCH → ${p.effect.toUpperCase()}`);
      let effect = p.effect;
      if (effect === "hold" && agent.trust === "autonomous" && risk !== "high") {
        effect = "allow";
        trace.push(`trust gate — ${agent.id} is autonomous, risk ${risk} → auto-clear`);
      }
      return { effect, policyName: p.name, trace };
    }
    trace.push(`${p.ord} ${p.name} — no match`);
  }
  trace.push("no policy matched → HOLD (fail-safe)");
  return { effect: "hold", policyName: "Fail-safe default", trace };
}
