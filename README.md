# GroundControl

**The identity and policy layer for AI agents.** Point any MCP agent at the gateway and every action it takes — on Kubernetes, GitHub, AWS, databases, Slack, Stripe, anything with an MCP server — is risk-scored, policy-checked, human-approved when it matters, and recorded in a tamper-evident audit chain.

Two parts live here:

1. **The website + simulated demo** (`index.html`, `app.html`) — client-side only, zero setup.
2. **The real product** (`gate/`, `supabase/`, `tower-live.html`) — a gateway that intercepts real agent tool calls (over stdio **or** the network), holds risky ones for human approval in a realtime console, and records everything in Supabase.

## Files

| File | What it is |
|---|---|
| `index.html` / `app.html` | Landing page + simulated demo console (overview, queue, timeline, agents, sandboxes, policies, flight recorder) |
| `gate/core.js` | **The shared engine** — upstream proxying, risk scoring, policy eval, approval wait, serialized hash-chain. Used by both gateways |
| `gate/gateway.js` | **stdio gateway** — one agent per process (Claude Code / Desktop / Cursor launch it locally) |
| `gate/gateway-http.js` | **hosted gateway** — one process, many agents over HTTP with bearer-token identity. `POST /mcp`, `POST /connect` (admin provisioning), `GET /healthz` |
| `gate/catalog.js` | Integration catalog — ~21 popular MCP servers (GitHub, AWS, Postgres, Slack, Stripe, Notion, Linear, Jira, Sentry…) with per-tool risk overrides |
| `gate/policy.js` | Policy engine — generic (server/tool/risk) + kubectl verbs; trust tiers; kill switch; revocation |
| `gate/classify.js` | Risk **scoring** (0–100 with named factors) for arbitrary tools + kubectl |
| `gate/chain.js` + `gate/verify-chain.js` | Tamper-evident SHA-256 audit chain + independent verifier / compliance-report generator |
| `gate/test-upstream.js` / `demo-agent-v2.js` / `test-http.js` | Demo business system + scripted agents (stdio & HTTP) to exercise the gate without real creds |
| `supabase/schema.sql` + `schema-v2.sql` | Schema + v2 migration (identity tokens, revocation, budgets, kill switch, audit chain, generic policies, risk columns) |
| `tower-live.html` | **Real Tower console** — Supabase Realtime; approve/deny unblocks the waiting gate; "+ Connect agent" wizard; kill switch; audit-chain verify |

## Multi-tenancy & auth (v0.4)

GroundControl is a real multi-tenant SaaS: each **company (org)** is isolated by Postgres row-level security. A logged-in user only ever sees their own org's agents, actions, policies, and audit chain — enforced in the database, not the app. `gate/test-tenancy.js` is the security proof: it stands up two companies and asserts neither can read or write the other's data (and that anonymous callers see nothing).

- **Console** uses the anon key + a user's login JWT; RLS scopes every query to `is_member(org_id)`.
- **Gateway** uses the service_role key (trusted infra) — bypasses RLS but stamps the correct `org_id`, taken from the agent, on every write. The audit chain is **per-org**.
- Agents must be **provisioned to an org** (created in the console) before they can act — an unprovisioned agent is refused, fail-closed.

## Setup

1. Supabase project → SQL Editor → run `supabase/schema.sql`, then `supabase/schema-v2.sql`, then `supabase/schema-v3.sql` (tenancy + auth + RLS).
2. **Auth → Providers → Email:** turn **off** "Confirm email" for instant signup (or configure SMTP). Otherwise new signups must confirm by email first.
3. `cd gate && cp .env.example .env` → fill in `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `SUPABASE_ANON_KEY`. `npm install`.
4. Open the console: `python -m http.server 8788` in the repo root → http://localhost:8788/tower-live.html → enter project URL + anon key, then **create your company** (signup). Click **+ Connect agent** and follow the wizard. Each agent is stamped with your org.
5. Bind a gateway to your org: set `GC_ORG_ID=<your org id>` (shown in the wizard's `.env` download) in `gate/.env`.
6. Verify isolation any time: `node gate/test-tenancy.js` → expect "TENANT ISOLATION HOLDS".

**Local agent (stdio):** the wizard's snippet is `claude mcp add groundcontrol -e GC_AGENT_ID=<name> -- node <path>/gate/gateway.js`.

**Remote agents (hosted):** run `GC_ADMIN_KEY=<secret> npm run hosted` in `gate/` (defaults to port 8760). The wizard's remote mode provisions a token via `POST /connect` and hands you `claude mcp add groundcontrol --transport http http://host:8760/mcp --header "Authorization: Bearer <token>"`. One gateway serves many agents; each token is its own identity with its own trust/budget/revocation.

**Real cluster (optional):** install Docker Desktop + `kind create cluster`, set `GC_DRY_RUN=0`. kubectl runs with `shell:false`, blocks kubeconfig/token/impersonation flag overrides, and the gate fails **closed** if the audit chain is unreachable.

`npm run demo` (stdio) and `npm run test:http` (hosted) walk the full approval-moment scenario. `node gate/verify-chain.js` re-proves the audit chain and writes a compliance report.

## Run it

Open `index.html` in any browser. That's it. (For a local server: `python -m http.server` in this folder, then http://localhost:8000.)

## What the demo console does

- A **simulation engine** generates agent actions every few seconds (kubectl-ai, K8sGPT, a Claude MCP agent, a kagent cost optimizer…), evaluates each against the **policy engine** (allow / hold / deny, first match wins), and streams results everywhere.
- **Clearance queue** — approve or deny held actions; decisions land in the timeline and flight recorder instantly.
- **Policies** — toggle rules on/off or add your own; they apply to the next generated action for real.
- **Agents** — change per-agent trust (read-only / guarded / autonomous), suspend/resume; the engine respects it.
- **Sandboxes** — Agent Sandbox fleet view: wake/suspend, create new ones (simulated provisioning).
- **Flight recorder** — full audit table with working CSV export.
- Light/dark theme (auto-detect + manual toggle), responsive, reduced-motion aware.

## Deploy

Static hosting anywhere: GitHub Pages, Netlify, Cloudflare Pages. Drag the folder in, done.

## Before you post it

- The demo banner says "Simulated cluster" on purpose — honesty demos better than vaporware.
- Product is proprietary; the pilot + design-partner CTAs go to a.merrout2000@gmail.com (swap in a Calendly link when you have one).

Suggested LinkedIn hook: screen-record the hero demo (agent tries `kubectl delete deployment`, gets caught by the gate, you deny it) — then link the live console.

## License

Proprietary — © 2026, all rights reserved. Do not redistribute.
