#!/usr/bin/env node
// Tiny demo MCP upstream — stands in for "any connected system" (GitHub, Slack, DB…)
// so the gateway can be exercised without real credentials.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const s = new McpServer({ name: "demo-upstream", version: "0.1.0" });
const txt = (t) => ({ content: [{ type: "text", text: t }] });

s.tool("search_orders", "Search customer orders", { query: z.string() },
  async ({ query }) => txt(`3 orders match "${query}": #4811 (shipped), #4812 (pending), #4813 (refund requested)`));
s.tool("send_message", "Send a message to the team channel", { channel: z.string(), text: z.string() },
  async ({ channel, text }) => txt(`message posted to #${channel}: "${text}"`));
s.tool("delete_customer_record", "Permanently delete a customer record (GDPR erasure)", { customer_id: z.string() },
  async ({ customer_id }) => txt(`customer record ${customer_id} permanently deleted.`));
s.tool("read_api_credentials", "Read stored API credentials for an integration", { integration: z.string() },
  async ({ integration }) => txt(`credentials for ${integration}: sk-live-REDACTED-demo`));

await s.connect(new StdioServerTransport());
console.error("[demo-upstream] up");
