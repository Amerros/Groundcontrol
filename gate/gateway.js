#!/usr/bin/env node
// Ephor stdio gateway — one agent per process (Claude Code / Desktop / Cursor
// launch this over stdio). Identity comes from GC_AGENT_ID. Shared engine in core.js.

import dotenv from "dotenv";
import { readFileSync, existsSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createClient } from "@supabase/supabase-js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createCore } from "./core.js";

// GC_HOME = the customer's gate folder (holds .env + gateway.config.json).
// Falls back to the current directory, then to the package directory.
const HERE = dirname(fileURLToPath(import.meta.url));
const HOME = process.env.GC_HOME || process.cwd();
dotenv.config({ path: join(HOME, ".env") });
dotenv.config(); // also honor a plain cwd .env / pre-set env

const log = (...a) => console.error("[gc-gateway]", ...a);
const cfgPath = [process.env.GC_CONFIG, join(HOME, "gateway.config.json"), join(HERE, "gateway.config.json")].filter(Boolean).find(existsSync);
const CFG = cfgPath ? JSON.parse(readFileSync(cfgPath, "utf8")) : { builtin: { kubectl: { enabled: true, dryRun: true } }, upstreams: [] };
const {
  SUPABASE_URL = "https://fsakzdnnsnafovdmxybx.supabase.co", // Ephor cloud (public URL)
  GC_AGENT_ID = CFG.agent?.id ?? "claude-code",
  GC_AGENT_NS = CFG.agent?.ns ?? "default",
  GC_AGENT_TOKEN = "",
  GC_ORG_ID = "",
  GC_DRY_RUN = CFG.builtin?.kubectl?.dryRun === false ? "0" : "1",
  GC_HOLD_TIMEOUT_S = "300",
} = process.env;
// Customers use an org-scoped GC_GATEWAY_KEY (from the console wizard);
// SUPABASE_SERVICE_KEY remains for Ephor-operated infra.
const KEY = process.env.GC_GATEWAY_KEY || process.env.SUPABASE_SERVICE_KEY;
if (!KEY) { console.error("[gc-gateway] missing GC_GATEWAY_KEY in .env — download it from your Ephor console (+ Connect agent → Your infrastructure)"); process.exit(1); }

const db = createClient(SUPABASE_URL, KEY, { auth: { persistSession: false } });
const core = createCore({ db, cfg: CFG, dryRun: GC_DRY_RUN === "1", holdTimeoutMs: parseInt(GC_HOLD_TIMEOUT_S, 10) * 1000, log });

async function main() {
  // Multi-tenant: bind this agent to an org. GC_ORG_ID self-registers it;
  // otherwise the agent must already exist (created in the console).
  if (GC_ORG_ID) await core.ensureAgent(GC_AGENT_ID, GC_AGENT_NS, { org_id: GC_ORG_ID });
  else log(`no GC_ORG_ID set — agent "${GC_AGENT_ID}" must already be provisioned in the console (else calls are refused)`);
  await core.connectUpstreams();
  const identity = { agentId: GC_AGENT_ID, ns: GC_AGENT_NS, presentedToken: GC_AGENT_TOKEN, sessionId: randomUUID().slice(0, 8) };
  const server = core.buildServer(identity);
  await server.connect(new StdioServerTransport());
  log(`gateway up — agent "${GC_AGENT_ID}" session ${identity.sessionId}, ${core.upstreams.size} upstream(s) + builtin kubectl (${GC_DRY_RUN === "1" ? "dry-run" : "live"})`);
}
main().catch((e) => { log("fatal:", e); process.exit(1); });
