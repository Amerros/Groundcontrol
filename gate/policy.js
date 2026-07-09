// GroundControl policy engine — first enabled match decides, trust gate can promote hold→allow.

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

export function evaluateV2({ server, tool, verb, ns, risk }, agent, policies, controls) {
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
