// Ephor gate core — the shared engine behind both the stdio gateway
// (one agent per process) and the hosted HTTP gateway (many agents, one process).
// Identity is resolved per connection; everything else — upstream proxying, risk
// scoring, policy evaluation, the approval wait, and the tamper-evident chain — is
// identical no matter how the agent connected.

import { spawn } from "node:child_process";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { READS, classify as classifyKubectl, evaluateV2 } from "./policy.js";
import { scoreTool, scoreKubectl, maintenanceWindowFactor, extractMoney } from "./classify.js";
import { GENESIS, eventHash } from "./chain.js";
import { overridesFor } from "./catalog.js";
import { createNotifier } from "./notify.js";
import { createSiem } from "./siem.js";
import { detectInjection, detectPII, redactDeep } from "./threats.js";

// Plans that include Slack/Teams approval notifications (Team and up; trials get everything).
const NOTIFY_PLANS = new Set(["trial", "team", "business", "enterprise"]);

const reply = (text, isError = false) => ({ content: [{ type: "text", text }], isError });
const tokenize = (cmd) => { const out = []; const re = /"([^"]*)"|'([^']*)'|(\S+)/g; let m; while ((m = re.exec(cmd))) out.push(m[1] ?? m[2] ?? m[3]); return out; };
const FORBIDDEN = ["--kubeconfig", "--token", "--server", "--as", "--as-group"];

export function createCore({ db, cfg, dryRun, holdTimeoutMs, log = () => {} }) {
  const notifier = createNotifier({
    slackUrl: process.env.SLACK_WEBHOOK_URL, teamsUrl: process.env.TEAMS_WEBHOOK_URL,
    consoleUrl: process.env.GC_CONSOLE_URL, log,
  });
  const siem = createSiem({ log });
  const upstreams = new Map();   // name → Client
  const toolIndex = new Map();   // exposedName → { server, tool, description, inputSchema }
  // Risk intelligence: catalog defaults for configured systems, overridden by explicit cfg.riskOverrides.
  const riskOverrides = { ...overridesFor((cfg.upstreams ?? []).map((u) => u.name)), ...(cfg.riskOverrides ?? {}) };

  // ---- shared reference data (cached PER ORG) ----
  const sharedCache = new Map(); // org_id → { at, policies, controls }
  const agentCache = new Map();  // id → { at, row }
  async function loadShared(orgId) {
    const hit = sharedCache.get(orgId);
    if (hit && Date.now() - hit.at < 3000) return hit;
    const [p, c, o] = await Promise.all([
      db.from("policies").select("*").eq("org_id", orgId),
      db.from("controls").select("*").eq("org_id", orgId).maybeSingle(),
      db.from("orgs").select("plan, plan_status, slack_webhook_url, settings").eq("id", orgId).maybeSingle(),
    ]);
    const entry = { at: Date.now(), policies: (!p.error && p.data) || [], controls: (!c.error && c.data) || { frozen: false }, org: (!o.error && o.data) || { plan: "trial" } };
    sharedCache.set(orgId, entry);
    return entry;
  }
  async function loadAgent(id) {
    const hit = agentCache.get(id);
    if (hit && Date.now() - hit.at < 3000) return hit.row;
    const { data } = await db.from("agents").select("*").eq("id", id).maybeSingle();
    agentCache.set(id, { at: Date.now(), row: data });
    return data;
  }
  async function agentByToken(token) {
    if (!token) return null;
    const { data } = await db.from("agents").select("*").eq("token", token).maybeSingle();
    return data;
  }

  // ---- tamper-evident recorder — one chain PER ORG (each tenant verifies its own) ----
  const chainHeads = new Map(); // org_id → head hash
  let chainLock = Promise.resolve();
  async function chainAppend(orgId, kind, actionId, payload) {
    let release;
    const prev = chainLock;
    chainLock = new Promise((r) => (release = r));
    await prev;
    try {
      let head = chainHeads.get(orgId);
      if (head === undefined) {
        const { data } = await db.from("audit_events").select("hash").eq("org_id", orgId).order("seq", { ascending: false }).limit(1);
        head = data?.[0]?.hash ?? GENESIS;
      }
      const hash = eventHash(head, kind, actionId, payload);
      const { error } = await db.from("audit_events").insert({ org_id: orgId, kind, action_id: actionId, payload, prev_hash: head, hash });
      if (error) { log("audit append failed:", error.message); return false; }
      chainHeads.set(orgId, hash);
      // Stream the record out to the customer's SIEM (per-org settings.siem, or env). Best-effort.
      try { siem.forward(sharedCache.get(orgId)?.org?.settings, { ts: new Date().toISOString(), org_id: orgId, kind, action_id: actionId, hash, ...payload }); } catch {}
      return true;
    } finally { release(); }
  }

  // ---- upstreams ----
  async function connectUpstreams() {
    for (const u of cfg.upstreams ?? []) {
      if (u.enabled === false) continue;
      try {
        const client = new Client({ name: `gc-gateway-${u.name}`, version: "0.3.0" });
        await client.connect(new StdioClientTransport({ command: u.command, args: u.args ?? [], env: { ...process.env, ...(u.env ?? {}) } }));
        const { tools } = await client.listTools();
        for (const t of tools) {
          const poisoned = detectInjection(t.description ?? "");
          if (poisoned.length) log(`⚠ tool-poisoning suspected: "${u.name}__${t.name}" description contains injection-style instructions — it will never auto-clear`);
          toolIndex.set(`${u.name}__${t.name}`, { server: u.name, tool: t.name, description: t.description ?? "", inputSchema: t.inputSchema ?? { type: "object" }, poisoned });
        }
        upstreams.set(u.name, client);
        log(`upstream "${u.name}" connected — ${tools.length} tools gated`);
      } catch (e) {
        log(`upstream "${u.name}" FAILED: ${e.message} — its tools are unavailable (fail-closed)`);
      }
    }
  }
  const connectedSystems = () => ["kubernetes(builtin)", ...upstreams.keys()];

  function runKubectl(argv) {
    return new Promise((resolve) => {
      if (dryRun) return resolve(`[dry-run] kubectl ${argv.join(" ")} — no cluster attached, command not executed.`);
      const child = spawn("kubectl", argv, { shell: false, windowsHide: true });
      let out = ""; const cap = (d) => { if (out.length < 12000) out += d.toString(); };
      child.stdout.on("data", cap); child.stderr.on("data", cap);
      child.on("error", (e) => resolve(`kubectl not runnable: ${e.message}`));
      child.on("close", (code) => resolve(out.trim() || `(exit ${code})`));
      setTimeout(() => { try { child.kill(); } catch {} }, 60000);
    });
  }

  async function waitForDecision(actionId, timeoutMs = holdTimeoutMs) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 1500));
      const { data } = await db.from("actions").select("verdict").eq("id", actionId).single();
      if (data && data.verdict !== "hold") return data.verdict;
    }
    await db.from("actions").update({ verdict: "expired", actor: "policy", decided_at: new Date().toISOString() }).eq("id", actionId).eq("verdict", "hold");
    return "expired";
  }

  // ---- approvals-become-policy ----
  // When a human keeps approving the SAME unruled, safe action, that repetition
  // is policy, not an approval request. After `threshold` approvals we learn a
  // narrowly-scoped allow rule so the queue shrinks over time instead of training
  // people to rubber-stamp. Guardrails: only actions held by the fail-safe default
  // (never ones an explicit hold/deny rule caught), never high-risk / irreversible
  // / money-moving / secret ops. Best-effort — any failure just skips, never
  // affects the action that already executed.
  async function maybePromoteToPolicy(agent, org, meta, heldBy) {
    const st = org.settings || {};
    const mode = st.auto_policy ?? "suggest";               // "off" | "suggest" | "auto"
    if (mode === "off") return;
    if (heldBy !== "Fail-safe default") return;              // don't override deliberate guardrails
    if (meta.risk === "high") return;
    if ((meta.factors ?? []).some((f) => /secret|irreversible|moves money/i.test(f))) return;
    const server = meta.server, tool = meta.tool;
    if (!server || !tool) return;
    const threshold = Number(st.auto_policy_threshold) > 0 ? Number(st.auto_policy_threshold) : 5;

    const { data: cur } = await db.from("approval_streaks").select("count")
      .eq("org_id", agent.org_id).eq("agent_id", agent.id).eq("server", server).eq("tool", tool).maybeSingle();
    const count = (cur?.count ?? 0) + 1;
    await db.from("approval_streaks").upsert(
      { org_id: agent.org_id, agent_id: agent.id, server, tool, count, updated_at: new Date().toISOString() },
      { onConflict: "org_id,agent_id,server,tool" });
    if (count < threshold) return;

    const name = `Auto: ${agent.id} may ${server}.${tool}`;
    const { data: exists } = await db.from("policies").select("id").eq("org_id", agent.org_id).eq("name", name).maybeSingle();
    if (exists) return;

    const enabled = mode === "auto";
    await db.from("policies").insert({
      org_id: agent.org_id, ord: 100, name,
      description: `Learned from ${count} human approvals of ${server}.${tool} (${meta.risk} risk). ${enabled ? "Auto-clearing now — disable to resume prompting." : "Review and enable to stop being asked."}`,
      agents: [agent.id], servers: [server], tools: [tool], risks: [meta.risk],
      ns_mode: null, effect: "allow", enabled, locked: false,
    });
    sharedCache.delete(agent.org_id);   // the new rule takes effect on the next action
    await chainAppend(agent.org_id, "policy-learned", null, { agent: agent.id, server, tool, risk: meta.risk, approvals: count, enabled, mode });
    await db.from("approval_streaks").update({ count: 0 }).eq("org_id", agent.org_id).eq("agent_id", agent.id).eq("server", server).eq("tool", tool);
    log(`approvals-become-policy: "${name}" ${enabled ? "ENABLED" : "suggested"} after ${count} approvals`);
  }

  // ---- the gate. identity = { agentId, ns, presentedToken, sessionId } ----
  async function gated(identity, meta, args, execute) {
    const t0 = Date.now();
    const agent = await loadAgent(identity.agentId);
    // Multi-tenant: an agent MUST be provisioned to an org (created in the console).
    // No org → we can't isolate its data, so we refuse. Fail closed.
    if (!agent || !agent.org_id) {
      return reply(`Ephor DENIED: agent "${identity.agentId}" is not provisioned. Create it in the Ephor console (it must belong to a company/org) before connecting.`, true);
    }
    const { policies, controls, org } = await loadShared(agent.org_id);

    // Per-org gate settings (console → Settings) beat the process-wide defaults.
    const st = org.settings || {};
    const mwWindow = Array.isArray(st.maintenance_window) && st.maintenance_window.length === 2 ? st.maintenance_window : cfg.maintenanceWindowUTC;
    const mw = maintenanceWindowFactor(mwWindow);
    if (mw && meta.score != null) {
      meta.score = Math.min(100, meta.score + 10);
      meta.factors = [...(meta.factors ?? []), mw];
    }
    const hi = Number(st.risk_high) || 70, med = Number(st.risk_medium) || 35;
    if (meta.score != null) meta.risk = meta.score >= hi ? "high" : meta.score >= med ? "medium" : "low";

    if (agent.token && agent.token !== identity.presentedToken) {
      await chainAppend(agent.org_id, "denied", null, { agent: agent.id, reason: "identity token mismatch" });
      return reply(`Ephor DENIED: identity token mismatch for agent "${agent.id}". This attempt was recorded.`, true);
    }
    if (agent.token_expires_at && new Date(agent.token_expires_at).getTime() < Date.now()) {
      await chainAppend(agent.org_id, "denied", null, { agent: agent.id, reason: "agent token expired" });
      return reply(`Ephor DENIED: the token for agent "${agent.id}" has expired. Re-issue it in the console. This attempt was recorded.`, true);
    }
    db.from("agents").update({ last_seen: new Date().toISOString() }).eq("id", agent.id).then(() => {});

    if (agent.budget_per_hour != null) {
      const { count } = await db.from("actions").select("id", { count: "exact", head: true })
        .eq("agent_id", agent.id).gte("ts", new Date(Date.now() - 3600e3).toISOString());
      if ((count ?? 0) >= agent.budget_per_hour) meta.budgetExceeded = true;
    }

    const v = evaluateV2(meta, agent, policies, controls);
    let effect = v.effect;
    if (meta.budgetExceeded && effect === "allow") { effect = "hold"; v.trace.push(`autonomy budget — ${agent.budget_per_hour}/h exceeded → escalate to HOLD`); v.policyName = "Autonomy budget"; }
    // Unverified identities never auto-clear anything non-trivial.
    if (agent.verified === false && effect === "allow" && meta.risk !== "low") { effect = "hold"; v.trace.push(`identity — ${agent.id} is unverified, ${meta.risk} risk → escalate to HOLD`); v.policyName = "Unverified identity"; }

    // PII / secrets are redacted in what we STORE and broadcast — never in what the
    // agent actually executes (that already happened with the real args).
    const row = {
      org_id: agent.org_id,
      agent_id: agent.id, server: meta.server, tool: meta.tool, verb: meta.verb ?? meta.tool,
      cmd: detectPII(meta.cmd || "").redacted, ns: meta.ns ?? null, risk: meta.risk, args: args ? redactDeep(args) : null,
      risk_score: meta.score ?? null, risk_factors: meta.factors ?? null,
      reason: args?.reason ? detectPII(String(args.reason)).redacted : null, policy_name: v.policyName, trace: v.trace, session_id: identity.sessionId,
      verdict: effect === "allow" ? "cleared" : effect === "deny" ? "denied" : "hold",
      actor: effect === "hold" ? null : "policy",
      decided_at: effect === "hold" ? null : new Date().toISOString(),
    };
    const { data: ins, error } = await db.from("actions").insert(row).select("id").single();
    if (error) return reply(`Ephor: flight recorder unavailable (${error.message}) — refusing fail-open execution.`, true);
    const id = ins.id;
    if (!(await chainAppend(agent.org_id, "proposed", id, { agent: agent.id, server: meta.server, tool: meta.tool, cmd: row.cmd, risk: meta.risk, score: meta.score ?? null, session: identity.sessionId, verdict: row.verdict, policy: v.policyName })))
      return reply("Ephor: audit chain unavailable — refusing fail-open execution.", true);
    log(`${agent.id} → [${meta.server}] ${meta.cmd} → ${effect.toUpperCase()} (${v.policyName})`);

    if (effect === "deny")
      return reply(`Ephor DENIED by "${v.policyName}".\nThis action is not permitted for agent "${agent.id}". The refusal was recorded in the audit chain. Do not retry; choose a compliant alternative or ask the operator.`, true);

    let verdict = row.verdict;
    if (effect === "hold") {
      log(`holding ${id} — waiting up to ${holdTimeoutMs / 1000}s for a human…`);
      const notif = { id, agent: agent.id, server: meta.server, cmd: row.cmd, risk: meta.risk, score: meta.score, factors: meta.factors, reason: row.reason, policy: v.policyName };
      const hooks = { slackUrl: org.slack_webhook_url || undefined }; // org's own channel ("Add to Slack") beats env defaults
      const notify = (notifier.enabled || !!org.slack_webhook_url) && NOTIFY_PLANS.has(org.plan ?? "trial");
      if (notify) notifier.notifyHold(notif, hooks);
      verdict = await waitForDecision(id, Number(st.hold_timeout_s) > 0 ? Number(st.hold_timeout_s) * 1000 : holdTimeoutMs);
      if (notify) notifier.notifyDecision(notif, verdict, verdict === "expired" ? "timeout" : "human operator", hooks);
      await chainAppend(agent.org_id, "decided", id, { verdict, by: verdict === "expired" ? "timeout" : "human" });
      if (verdict === "denied") return reply(`Ephor: a human operator DENIED this action. The decision is recorded. Do not retry; explain your goal to the operator instead.`, true);
      if (verdict === "expired") return reply(`Ephor: clearance window expired (auto-deny). The action was NOT executed.`, true);
      // verdict === "approved": a human said yes to something nobody had a rule for.
      try { await maybePromoteToPolicy(agent, org, meta, v.policyName); } catch (e) { log("auto-policy skipped:", e.message); }
    }
    try {
      const out = await execute();
      const latency = Date.now() - t0;
      // Redact PII/secrets in the STORED output; the agent already received the real thing.
      await db.from("actions").update({ output: detectPII(String(out)).redacted.slice(0, 8000), latency_ms: latency, verdict: verdict === "approved" ? "approved" : "cleared" }).eq("id", id);
      await chainAppend(agent.org_id, "executed", id, { latency_ms: latency, ok: true });
      return reply((verdict === "approved" ? "Ephor: APPROVED by human operator — executed.\n" : "") + out);
    } catch (e) {
      await db.from("actions").update({ output: String(e.message).slice(0, 2000), verdict: "error" }).eq("id", id);
      await chainAppend(agent.org_id, "error", id, { error: String(e.message).slice(0, 500) });
      return reply(`Execution failed: ${e.message}`, true);
    }
  }

  function addReason(schema) {
    const s = JSON.parse(JSON.stringify(schema ?? { type: "object" }));
    s.properties = s.properties ?? {};
    if (!s.properties.reason) s.properties.reason = { type: "string", description: "Why you need this action — shown to the human operator if held" };
    return s;
  }
  function toolDefs() {
    const tools = [];
    if (cfg.builtin?.kubectl?.enabled !== false) tools.push({
      name: "kubectl",
      description: "Run a kubectl command THROUGH the Ephor gate. Reads usually auto-clear; risky actions may pause for human approval (this call waits) or be denied. Always pass `reason` — the operator sees it in the approval queue.",
      inputSchema: { type: "object", properties: { command: { type: "string", description: "Full kubectl command" }, reason: { type: "string", description: "Why you need this — shown to the human operator" } }, required: ["command"] },
    });
    for (const [exposed, t] of toolIndex) tools.push({ name: exposed, description: `[gated via Ephor — may pause for human approval] ${t.description}`, inputSchema: addReason(t.inputSchema) });
    tools.push({ name: "gate_status", description: "This agent's standing with Ephor: identity, trust, budget, policies, connected systems.", inputSchema: { type: "object", properties: {} } });
    return tools;
  }

  async function callTool(identity, name, args = {}) {
    if (name === "gate_status") {
      const agent = await loadAgent(identity.agentId);
      if (!agent || !agent.org_id) return reply(JSON.stringify({ agent: identity.agentId, status: "not provisioned", note: "create this agent in the Ephor console first" }, null, 2));
      const { policies, controls } = await loadShared(agent.org_id);
      return reply(JSON.stringify({
        agent: agent.id, org: agent.org_id, trust: agent.trust ?? "guarded", status: agent.status ?? "active",
        budget_per_hour: agent.budget_per_hour ?? null, frozen: !!controls.frozen,
        policies: policies.filter((p) => p.enabled).length, connected_systems: connectedSystems(), session: identity.sessionId,
      }, null, 2));
    }
    if (name === "kubectl") {
      let argv = tokenize(String(args.command ?? "").trim());
      if (argv[0] === "kubectl") argv = argv.slice(1);
      if (!argv.length) return reply("Ephor: empty command.", true);
      const bad = argv.find((a) => FORBIDDEN.some((f) => a === f || a.startsWith(f + "=")));
      if (bad) return reply(`Ephor DENIED: flag ${bad} is not allowed through the gate.`, true);
      const { verb, ns } = classifyKubectl(argv);
      const sc = scoreKubectl(verb, ns, READS, argv);
      return gated(identity, { server: "kubernetes", tool: "kubectl", cmd: "kubectl " + argv.join(" "), verb, ns, risk: sc.level, score: sc.score, factors: sc.factors, amount: null, args }, args, async () => runKubectl(argv));
    }
    const t = toolIndex.get(name);
    if (!t) return reply(`Unknown tool "${name}".`, true);
    const { reason, ...fwd } = args;
    const sc = scoreTool(t.server, t.tool, fwd, riskOverrides);
    if (t.poisoned?.length) { sc.score = Math.max(sc.score, 75); sc.level = "high"; sc.factors = [...(sc.factors ?? []), "upstream tool description contains injection instructions — tool poisoning (high)"]; }
    return gated(identity, { server: t.server, tool: t.tool, cmd: `${t.server}.${t.tool}(${JSON.stringify(fwd).slice(0, 160)})`, risk: sc.level, score: sc.score, factors: sc.factors, amount: extractMoney(t.server, t.tool, fwd), args: fwd }, args, async () => {
      const res = await upstreams.get(t.server).callTool({ name: t.tool, arguments: fwd });
      return (res.content ?? []).map((c) => c.type === "text" ? c.text : `[${c.type}]`).join("\n") || "(no output)";
    });
  }

  // Build a fresh MCP Server bound to one agent identity (used per stdio process or per HTTP session).
  function buildServer(identity) {
    const server = new Server({ name: "ephor-gateway", version: "0.3.0" }, { capabilities: { tools: {} } });
    server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: toolDefs() }));
    server.setRequestHandler(CallToolRequestSchema, async (req) => callTool(identity, req.params.name, req.params.arguments ?? {}));
    return server;
  }

  async function ensureAgent(id, ns, extra = {}) {
    await db.from("agents").upsert({ id, name: id, kind: "MCP agent", conn: "Ephor gateway", ns, ...extra }, { onConflict: "id", ignoreDuplicates: true });
  }

  return { connectUpstreams, buildServer, ensureAgent, agentByToken, connectedSystems, toolDefs, callTool, gated, upstreams, toolIndex };
}
