#!/usr/bin/env node
// v0.2 scripted agent — talks to the universal gateway like any MCP agent would.
// Story: status → low-risk read (clears) → medium write (autonomous trust clears)
//        → GDPR delete (risk 70+, HELD for human) → kubectl read (clears).
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const say = (s) => console.log("\x1b[36m[agent]\x1b[0m", s);
const client = new Client({ name: "demo-agent", version: "0.2.0" });
await client.connect(new StdioClientTransport({
  command: process.execPath, args: ["gateway.js"],
  env: { ...process.env, GC_AGENT_ID: "demo-agent" },
}));
say("connected through the GroundControl gateway");

async function call(name, args) {
  say(`→ ${name} ${JSON.stringify(args)}`);
  const r = await client.callTool({ name, arguments: args });
  console.log(r.content[0].text.split("\n").slice(0, 5).join("\n") + "\n");
}

await call("gate_status", {});
await call("demo__search_orders", { query: "refund pending", reason: "Triaging a customer complaint about a stuck refund." });
await call("demo__send_message", { channel: "support", text: "Order #4813 refund unblocked, processing now.", reason: "Keep the support team in the loop." });
say("now the risky one — GDPR erasure. Watch the clearance queue…");
await call("demo__delete_customer_record", { customer_id: "cus_4813", reason: "Verified GDPR erasure request #ER-2291 — 30-day deadline is tomorrow." });
await call("kubectl", { command: "kubectl get pods -n payments", reason: "Routine health sweep." });
say("done — flight recorder has the full session.");
await client.close();
process.exit(0);
