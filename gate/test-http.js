#!/usr/bin/env node
// End-to-end test of the hosted HTTP gateway: provision an agent, connect a
// remote MCP client over HTTP with its token, exercise the gate.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const BASE = process.env.GC_BASE || "http://127.0.0.1:8760";
const ADMIN = process.env.GC_ADMIN_KEY || "test-admin-key";
const say = (s) => console.log("\x1b[35m[http-test]\x1b[0m", s);

// 1) provision an agent + token via the admin endpoint
const prov = await fetch(`${BASE}/connect`, {
  method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${ADMIN}` },
  body: JSON.stringify({ agent_id: "remote-demo", trust: "guarded" }),
}).then((r) => r.json());
say(`provisioned: ${prov.agent_id}  token ${prov.token.slice(0, 12)}…  endpoint ${prov.endpoint}`);

// 2) connect a remote MCP client with that token
const client = new Client({ name: "remote-agent", version: "0.1.0" });
await client.connect(new StreamableHTTPClientTransport(new URL(prov.endpoint), {
  requestInit: { headers: { Authorization: `Bearer ${prov.token}` } },
}));
say("connected over HTTP");

const call = async (name, args) => {
  say(`→ ${name} ${JSON.stringify(args)}`);
  const r = await client.callTool({ name, arguments: args });
  console.log("   " + r.content[0].text.split("\n")[0]);
};

await call("gate_status", {});
await call("kubectl", { command: "kubectl get pods -n payments", reason: "remote health check" });
say("now a high-risk one — it will HOLD; approve it in the Tower or via API…");
await call("kubectl", { command: "kubectl delete deployment payments-api -n payments", reason: "remote cleanup test" });
say("done.");
await client.close();
process.exit(0);
