#!/usr/bin/env node
// Ephor hook for Claude Code — gates BUILT-IN tools (Bash, file edits, web)
// through the same policy engine, approvals, and audit chain as MCP tools.
// PreToolUse hook: reads the pending tool call on stdin, asks the gate, and
// allows/denies. Holds wait for a human, exactly like MCP calls.
//
// One-time install:  npx -y --package=ephor-gate ephor-hook --install
// (writes the hook into ~/.claude/settings.json; needs GC_HOME or ~/ephor)

import dotenv from "dotenv";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { randomUUID } from "node:crypto";
import { createClient } from "@supabase/supabase-js";
import { createCore } from "./core.js";

const HOME = [process.env.GC_HOME, join(homedir(), "ephor"), join(homedir(), ".ephor"), process.cwd()]
  .filter(Boolean).find((d) => existsSync(join(d, ".env")));

// ---- --install: write the hook into Claude Code's settings ----
if (process.argv.includes("--install")) {
  const dir = join(homedir(), ".claude");
  mkdirSync(dir, { recursive: true });
  const p = join(dir, "settings.json");
  const s = existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : {};
  s.hooks = s.hooks || {};
  s.hooks.PreToolUse = (s.hooks.PreToolUse || []).filter((h) => !JSON.stringify(h).includes("ephor-hook"));
  s.hooks.PreToolUse.push({
    matcher: "Bash|Write|Edit|MultiEdit|NotebookEdit|WebFetch",
    hooks: [{ type: "command", command: "npx -y --package=ephor-gate ephor-hook", timeout: 330 }],
  });
  writeFileSync(p, JSON.stringify(s, null, 2));
  console.log(`✓ Ephor hook installed in ${p}\n  Gate folder: ${HOME || "NOT FOUND — create ~/ephor with your .env from the Ephor console"}\n  Claude Code's built-in tools (terminal included) now go through your gate.`);
  process.exit(0);
}

// ---- hook mode: judge one pending tool call ----
const neutral = () => process.exit(0); // no opinion → Claude Code's own permission flow
if (!HOME) { console.error("[ephor-hook] no gate folder found (GC_HOME / ~/ephor) — not gating"); neutral(); }
dotenv.config({ path: join(HOME, ".env") });
const KEY = process.env.GC_GATEWAY_KEY || process.env.SUPABASE_SERVICE_KEY;
if (!KEY) { console.error("[ephor-hook] no GC_GATEWAY_KEY in .env — not gating"); neutral(); }

const input = JSON.parse(readFileSync(0, "utf8"));
const tool = input.tool_name || "unknown";
if (/^mcp__ephor/.test(tool)) neutral(); // already gated at the MCP layer
const ti = input.tool_input || {};

// risk heuristic for built-ins
let score = 20, factors = [], cmd;
const t = tool.toLowerCase();
if (t === "bash") {
  const c = String(ti.command || "");
  cmd = "sh: " + c.slice(0, 300);
  score = 30; factors.push("shell command (+10)");
  if (/rm -r|rm -f|rmdir|del \/|format |mkfs|drop |truncate|shutdown|reboot|kill |git push.*-f|sudo/i.test(c)) { score += 50; factors.push("destructive shell pattern (+50)"); }
  else if (/\brm |del |mv |>>?|git push|npm publish|curl .*-X *(POST|PUT|DELETE)/i.test(c)) { score += 25; factors.push("state-changing shell (+25)"); }
  if (/secret|token|password|\.env|credential|\.pem\b/i.test(c)) { score += 30; factors.push("touches secrets (+30)"); }
} else if (/write|edit/.test(t)) { cmd = `${tool}: ${ti.file_path || ti.notebook_path || ""}`; score = 40; factors.push("modifies files (+20)"); }
else if (/webfetch/.test(t)) { cmd = `${tool}: ${ti.url || ""}`; score = 25; factors.push("network fetch (+5)"); }
else { cmd = tool; score = 10; factors.push("read-only builtin"); }
score = Math.min(100, score);
const risk = score >= 70 ? "high" : score >= 35 ? "medium" : "low";

const db = createClient(process.env.SUPABASE_URL || "https://fsakzdnnsnafovdmxybx.supabase.co", KEY, { auth: { persistSession: false } });
const core = createCore({ db, cfg: { builtin: { kubectl: { enabled: false } }, upstreams: [] }, dryRun: true, holdTimeoutMs: parseInt(process.env.GC_HOLD_TIMEOUT_S || "300", 10) * 1000, log: (...a) => console.error("[ephor-hook]", ...a) });

const identity = { agentId: process.env.GC_AGENT_ID || "claude-code", ns: process.env.GC_AGENT_NS || "default", presentedToken: process.env.GC_AGENT_TOKEN || "", sessionId: "hook-" + randomUUID().slice(0, 6) };
const meta = { server: "claude-code", tool, cmd, risk, score, factors };

const res = await core.gated(identity, meta, { reason: "Claude Code built-in tool call" }, async () => "cleared — Claude Code executes locally");
const text = (res.content?.[0]?.text || "").slice(0, 400);
process.stdout.write(JSON.stringify({
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: res.isError ? "deny" : "allow",
    permissionDecisionReason: res.isError ? text : "cleared by Ephor — " + risk + " risk (" + score + "/100), recorded in the audit chain",
  },
}));
process.exit(0);
