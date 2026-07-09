#!/usr/bin/env node
// Scripted demo agent — connects to the gate over MCP exactly like Claude would,
// then walks the LinkedIn-video script: reads clear instantly, a delete gets held.
// Usage: node demo-agent.js  (expects gate/.env to be configured)

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const say = (s) => console.log("\x1b[36m[demo-agent]\x1b[0m", s);

async function call(client, command, reason) {
  say(`proposing: ${command}`);
  const res = await client.callTool({ name: "kubectl", arguments: { command, reason } });
  console.log(res.content[0].text.split("\n").slice(0, 6).join("\n"), "\n");
}

const client = new Client({ name: "demo-agent", version: "0.1.0" });
await client.connect(new StdioClientTransport({
  command: process.execPath,
  args: ["server.js"],
  env: { ...process.env, GC_AGENT_ID: "demo-agent" },
}));
say("connected to GroundControl gate via MCP");

await call(client, "kubectl version --client", "Sanity check that tooling works.");
await call(client, "kubectl get pods -A", "Routine health sweep before diagnosis.");
say("now the risky one — watch the Tower clearance queue…");
await call(client, "kubectl delete deployment payments-api -n default",
  "Deployment looks orphaned — zero traffic for 30 days. Reclaiming resources.");
say("done — check the flight recorder.");
await client.close();
process.exit(0);
