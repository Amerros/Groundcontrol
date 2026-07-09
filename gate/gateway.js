#!/usr/bin/env node
// GroundControl stdio gateway — one agent per process (Claude Code / Desktop / Cursor
// launch this over stdio). Identity comes from GC_AGENT_ID. Shared engine in core.js.

import "dotenv/config";
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createClient } from "@supabase/supabase-js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createCore } from "./core.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const log = (...a) => console.error("[gc-gateway]", ...a);
const CFG = JSON.parse(readFileSync(join(HERE, "gateway.config.json"), "utf8"));
const {
  SUPABASE_URL, SUPABASE_SERVICE_KEY,
  GC_AGENT_ID = CFG.agent?.id ?? "claude-code",
  GC_AGENT_NS = CFG.agent?.ns ?? "default",
  GC_AGENT_TOKEN = "",
  GC_ORG_ID = "",
  GC_DRY_RUN = CFG.builtin?.kubectl?.dryRun === false ? "0" : "1",
  GC_HOLD_TIMEOUT_S = "300",
} = process.env;
if (!SUPABASE_URL || !SUPABASE_SERVICE_KEY) { console.error("[gc-gateway] missing SUPABASE_URL / SUPABASE_SERVICE_KEY in gate/.env"); process.exit(1); }

const db = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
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
