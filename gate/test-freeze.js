#!/usr/bin/env node
// Kill-switch proof: with controls.frozen=true, even a low-risk read is denied.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const client = new Client({ name: "freeze-test", version: "0.2.0" });
await client.connect(new StdioClientTransport({
  command: process.execPath, args: ["gateway.js"],
  env: { ...process.env, GC_AGENT_ID: "demo-agent" },
}));
const r = await client.callTool({ name: "demo__search_orders", arguments: { query: "anything", reason: "testing the kill switch" } });
console.log(r.content[0].text.split("\n")[0]);
await client.close();
process.exit(0);
