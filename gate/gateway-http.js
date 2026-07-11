#!/usr/bin/env node
// Ephor hosted gateway — one process, many agents, over the network.
//
// Run it once (on a server, or locally) and remote agents connect over HTTP with
// a bearer token instead of installing anything. Each token maps to an agent
// identity; every call is gated by the same core engine as the stdio gateway.
//
//   POST /mcp    MCP Streamable HTTP endpoint (agents connect here)
//   POST /connect  admin: provision an agent + token (needs GC_ADMIN_KEY)
//   GET  /healthz  liveness + connected-systems

import dotenv from "dotenv";
import { readFileSync, existsSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import express from "express";
import { createClient } from "@supabase/supabase-js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { createCore } from "./core.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const HOME = process.env.GC_HOME || process.cwd();
dotenv.config({ path: join(HOME, ".env") });
dotenv.config();

const log = (...a) => console.error("[gc-http]", ...a);
const cfgPath = [process.env.GC_CONFIG, join(HOME, "gateway.config.json"), join(HERE, "gateway.config.json")].filter(Boolean).find(existsSync);
const CFG = cfgPath ? JSON.parse(readFileSync(cfgPath, "utf8")) : { builtin: { kubectl: { enabled: true, dryRun: true } }, upstreams: [] };
const {
  SUPABASE_URL = "https://fsakzdnnsnafovdmxybx.supabase.co",
  PORT,                    // injected by Railway/Fly/Render — takes precedence
  GC_PORT = PORT || "8760",
  GC_ADMIN_KEY = "",
  GC_ORG_ID = "",
  GC_DRY_RUN = CFG.builtin?.kubectl?.dryRun === false ? "0" : "1",
  GC_HOLD_TIMEOUT_S = "300",
} = process.env;
const KEY = process.env.GC_GATEWAY_KEY || process.env.SUPABASE_SERVICE_KEY;
if (!SUPABASE_URL || !KEY) { console.error("[gc-http] missing GC_GATEWAY_KEY (or SUPABASE_SERVICE_KEY) in .env"); process.exit(1); }

const db = createClient(SUPABASE_URL, KEY, { auth: { persistSession: false } });
const core = createCore({ db, cfg: CFG, dryRun: GC_DRY_RUN === "1", holdTimeoutMs: parseInt(GC_HOLD_TIMEOUT_S, 10) * 1000, log });

const bearer = (req) => (req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim();
const transports = {};  // sessionId → { transport, identity }

const app = express();
app.use(express.json({ limit: "4mb" }));
app.use((_req, res, next) => { // permissive CORS so a browser console can call /connect and agents can post
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, mcp-session-id, mcp-protocol-version");
  res.setHeader("Access-Control-Expose-Headers", "mcp-session-id");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
  if (_req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.get("/", (_req, res) => res.json({ service: "Ephor gate", docs: "https://ephor.dev", connect: "POST /mcp with 'Authorization: Bearer <agent token>' — get a token from your Tower console (+ Connect agent)" }));
app.get("/healthz", (_req, res) => res.json({ ok: true, systems: core.connectedSystems(), sessions: Object.keys(transports).length }));

// Admin: provision an agent and its connection token (returns the token once).
app.post("/connect", async (req, res) => {
  if (!GC_ADMIN_KEY || bearer(req) !== GC_ADMIN_KEY) return res.status(401).json({ error: "admin key required" });
  const { agent_id, ns = "default", trust = "guarded", budget_per_hour = null, org_id = GC_ORG_ID } = req.body || {};
  if (!agent_id) return res.status(400).json({ error: "agent_id required" });
  if (!org_id) return res.status(400).json({ error: "org_id required (set GC_ORG_ID or pass org_id) — every agent belongs to a company/org" });
  const token = "gck_" + randomUUID().replace(/-/g, "");
  const { error } = await db.from("agents").upsert(
    { id: agent_id, name: agent_id, kind: "MCP agent", conn: "Ephor (hosted)", ns, trust, budget_per_hour, token, status: "active", org_id },
    { onConflict: "id" });
  if (error) return res.status(500).json({ error: error.message });
  const base = `${req.protocol}://${req.get("host")}`;
  log(`provisioned agent "${agent_id}" (trust ${trust})`);
  res.json({ agent_id, token, endpoint: `${base}/mcp`,
    mcp_config: { mcpServers: { ephor: { type: "http", url: `${base}/mcp`, headers: { Authorization: `Bearer ${token}` } } } } });
});

// MCP Streamable HTTP endpoint.
app.post("/mcp", async (req, res) => {
  const sid = req.headers["mcp-session-id"];
  let entry = sid ? transports[sid] : null;

  if (!entry && isInitializeRequest(req.body)) {
    const token = bearer(req);
    const agent = await core.agentByToken(token);
    if (!agent) return res.status(401).json({ jsonrpc: "2.0", error: { code: -32001, message: "invalid or missing agent token" }, id: null });
    if (agent.status === "revoked") return res.status(403).json({ jsonrpc: "2.0", error: { code: -32002, message: "agent revoked" }, id: null });

    const identity = { agentId: agent.id, ns: agent.ns, presentedToken: token, sessionId: randomUUID().slice(0, 8) };
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (newSid) => { transports[newSid] = { transport, identity }; log(`agent "${agent.id}" session ${newSid.slice(0, 8)} up`); },
    });
    transport.onclose = () => { if (transport.sessionId) delete transports[transport.sessionId]; };
    const server = core.buildServer(identity);
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
    return;
  }
  if (!entry) return res.status(400).json({ jsonrpc: "2.0", error: { code: -32000, message: "no valid session; initialize first" }, id: null });
  await entry.transport.handleRequest(req, res, req.body);
});

// SSE stream + session teardown.
const sessionReq = async (req, res) => {
  const sid = req.headers["mcp-session-id"];
  const entry = sid ? transports[sid] : null;
  if (!entry) return res.status(400).send("unknown session");
  await entry.transport.handleRequest(req, res);
};
app.get("/mcp", sessionReq);
app.delete("/mcp", sessionReq);

async function main() {
  await core.connectUpstreams();
  app.listen(parseInt(GC_PORT, 10), () => {
    log(`hosted gateway up on :${GC_PORT} — ${core.upstreams.size} upstream(s) + builtin kubectl (${GC_DRY_RUN === "1" ? "dry-run" : "live"})`);
    log(`agents connect at POST /mcp with 'Authorization: Bearer <token>'`);
    if (!GC_ADMIN_KEY) log("note: GC_ADMIN_KEY unset — /connect provisioning disabled (set it to enable the wizard's remote mode)");
  });
}
main().catch((e) => { log("fatal:", e); process.exit(1); });
