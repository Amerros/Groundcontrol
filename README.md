,  (optional — where the contact form emails land; defaults to hello@ephor.dev)# Ephor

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
| `gate/policy.js` | Policy engine — generic (server/tool/risk) + kubectl verbs; trust tiers; kill switch; revocation; **ABAC conditions** (amount / arg / risk / time) |
| `gate/classify.js` | Risk **scoring** (0–100 with named factors) — reversibility, money-at-risk, blast radius, secrets, **prompt-injection/PII** — for arbitrary tools + kubectl. `test-classify.js` + `test-threats.js` prove it |
| `gate/threats.js` | Runtime threat heuristics — prompt injection, tool poisoning, PII/secret detection + redaction. Feeds the score; redacts the record |
| `gate/siem.js` | SIEM streaming — forwards every audit event to webhook / Datadog / Splunk (per-org or env). Best-effort, never blocks the gate |
| `gate/chain.js` + `gate/verify-chain.js` | Tamper-evident SHA-256 audit chain + independent verifier / compliance-report generator |
| `gate/test-upstream.js` / `demo-agent-v2.js` / `test-http.js` | Demo business system + scripted agents (stdio & HTTP) to exercise the gate without real creds |
| `supabase/schema.sql` + `schema-v2.sql` | Schema + v2 migration (identity tokens, revocation, budgets, kill switch, audit chain, generic policies, risk columns) |
| `tower-live.html` | **Real Tower console** — Supabase Realtime; approve/deny unblocks the waiting gate; "+ Connect agent" wizard; kill switch; audit-chain verify |

## Multi-tenancy & auth (v0.4)

Ephor is a real multi-tenant SaaS: each **company (org)** is isolated by Postgres row-level security. A logged-in user only ever sees their own org's agents, actions, policies, and audit chain — enforced in the database, not the app. `gate/test-tenancy.js` is the security proof: it stands up two companies and asserts neither can read or write the other's data (and that anonymous callers see nothing).

- **Console** uses the anon key + a user's login JWT; RLS scopes every query to `is_member(org_id)`.
- **Gateway** uses the service_role key (trusted infra) — bypasses RLS but stamps the correct `org_id`, taken from the agent, on every write. The audit chain is **per-org**.
- Agents must be **provisioned to an org** (created in the console) before they can act — an unprovisioned agent is refused, fail-closed.

## Slack / Teams approvals (v0.5)

When the gate holds an action, approvers get pinged where they live:

- **Slack** — customers click **"Add to Slack"** in the console's Plan card (v0.6): Slack asks which channel, one click, done — the webhook is stored on *their org row* (`supabase/schema-v5.sql`), so one hosted gateway pings each company's own channel. The message carries the command, risk score + factors, the agent's reasoning, and **Approve / Deny buttons** that decide the action for real — the waiting gate unblocks within ~2 s and the decision lands in the audit chain, same as a console click. Vendor setup (once): Slack app with *Incoming Webhooks* on, *OAuth Redirect URL* `https://<your-vercel-app>/api/slack-oauth`, *Interactivity Request URL* `https://<your-vercel-app>/api/slack`; env vars `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET` on Vercel. (`SLACK_WEBHOOK_URL` in `gate/.env` still works as a single-tenant fallback.)
- **Teams** — set `TEAMS_WEBHOOK_URL` (channel → Workflows → *"Post to a channel when a webhook request is received"*). Approvers get an Adaptive Card with the details and a deep link into the clearance queue.

Notifications are a **Team-plan feature** (trials included) — the gate checks the org's plan before sending. `GC_CONSOLE_URL` controls the links.

## Billing & plan enforcement (v0.5)

Run `supabase/schema-v4.sql` → `schema-v9.sql` → `schema-v10.sql`. The pricing page's numbers are enforced **in the database**, so the console and the gateway hit the same wall: agent counts per plan (developer 2 · team 10 · business/enterprise unlimited) via a before-insert trigger, and per-plan action retention (developer 7d · team 90d · business 1yr · enterprise 10yr) purged daily by `/api/purge` (Vercel cron) or pg_cron. The audit chain is never pruned — it's the compliance artifact.

**Reverse trial** (schema-v10): a new company starts on `trial` = full Team-level access for **7 days**, then `expire_trials()` (run by the same daily `/api/purge` cron) drops it to the free **developer** plan and emails the owner. Data is kept; only limits shrink. Upgrading via Stripe opts out. This is the PLG reverse-trial model — the decision lands on day 7, at peak activation.

**Approvals-become-policy** (schema-v9 `approval_streaks`, engine in `gate/core.js`): when a human keeps approving the *same* action that no rule covered, the gate learns a narrowly-scoped allow rule so the queue shrinks over time instead of training people to rubber-stamp. Guardrails: only actions held by the fail-safe default (never ones an explicit hold/deny rule caught), never high-risk / irreversible / money-moving / secret ops. Controlled by `orgs.settings.auto_policy` (`suggest` = create the rule disabled for one-click enable, the default · `auto` = enable it live · `off`) and `auto_policy_threshold` (default 5). Every learned rule is written to the audit chain.

Upgrades: the console's **Plan** card opens Stripe Checkout (`/api/stripe-checkout`, plans `team` $49/seat·mo · `business` $99/seat·mo, monthly or annual). Create those two products in Stripe and set `STRIPE_PRICE_TEAM` / `STRIPE_PRICE_BUSINESS` (+ `_YEARLY`) — the old `$199/$499/$1,499` prices are retired. The Stripe webhook (`/api/stripe-webhook`) syncs `orgs.plan`. Cancelling downgrades to the free **developer** plan; nothing is deleted.

## Runtime threats, SIEM & fine-grained policy (v1.5)

Run `supabase/schema-v11.sql`. Three additions, all enforced in the gate:

- **Runtime threat detection** (`gate/threats.js`, folded into `gate/classify.js`): prompt-injection and PII/secret patterns in tool arguments add a **named risk factor** and push the action toward a hold; a poisoned upstream tool (injection hidden in its MCP description) is flagged at connect and never auto-clears; PII/secrets are **redacted in the stored record and in Slack** (never in what the agent executes). Not an ML firewall — cheap, explainable heuristics. Proven by `gate/test-threats.js`.
- **SIEM streaming** (`gate/siem.js`): every audit event is forwarded live to the customer's pipeline — webhook, Datadog Logs, or Splunk HEC — from `orgs.settings.siem` (per-org) or env (`SIEM_WEBHOOK_URL` · `DATADOG_API_KEY`[`/DATADOG_SITE`] · `SPLUNK_HEC_URL`+`SPLUNK_HEC_TOKEN`). Fire-and-forget; a failing sink never blocks the gate.
- **ABAC policy conditions** (`policies.conditions` jsonb, `gate/policy.js`): a rule can require `max_amount` / `min_amount`, `risk_at_most` / `risk_at_least`, `arg_equals`, `arg_matches`, or a `time_utc` window — e.g. *auto-allow Stripe refunds under $100, hold above*. Set via SQL/API today (no console editor yet).
- **Identity hardening** (`agents.token_expires_at`, `agents.verified`): expired tokens are denied and recorded; unverified agents never auto-clear a non-low action. (Full OAuth/OIDC passthrough to upstreams is deliberately **not** built yet — this is the honest foundation.)

## Deploy (Vercel)

The static site (landing, demo, Tower console) plus the `api/` serverless endpoints (Slack interactivity, Stripe checkout + webhook, retention cron) deploy to Vercel as-is — import the GitHub repo, no build step. Before deploying, bake your Supabase URL + anon key into `tower-live.html` (the `BAKED` constant at the top of its script) so visitors skip the config screen. **The gateway itself does not run on Vercel** — it's a long-lived process (MCP sessions, approval waits); run `gate/` on a VPS/Fly/Railway or locally next to the agent.

Vercel env vars: `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_KEY`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_STARTER`, `STRIPE_PRICE_TEAM`, `STRIPE_PRICE_BUSINESS`, `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET`, `CRON_SECRET`, `RESEND_API_KEY` + `EMAIL_FROM` (transactional email — team invites and purchase welcome; verify your domain in Resend first, and set the same SMTP in Supabase Auth for signup-confirmation mail), `SUPABASE_JWT_SECRET` (Supabase → Settings → API — lets `/api/gateway-key` mint org-scoped gateway keys for self-hosted gates; customers never see the service key).

## Self-hosted gates (v1.2)

Customers run the gate on their own machines via the `ephor-gate` npm package (`npx -y ephor-gate` with `GC_HOME=<their folder>` holding `.env` + `gateway.config.json`, both generated by the console wizard). Their `.env` contains an **org-scoped gateway key** (JWT with `gw_org` claim, RLS in `supabase/schema-v8.sql`) — it can only read/write its own org. Publish the package with `cd gate && npm publish` after any gate change.

## Setup

1. Supabase project → SQL Editor → run `supabase/schema.sql`, then `supabase/schema-v2.sql`, then `supabase/schema-v3.sql` (tenancy + auth + RLS), then `supabase/schema-v4.sql` (billing + plan enforcement).
2. **Auth → Providers → Email:** turn **off** "Confirm email" for instant signup (or configure SMTP). Otherwise new signups must confirm by email first.
3. `cd gate && cp .env.example .env` → fill in `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `SUPABASE_ANON_KEY`. `npm install`.
4. Open the console: `python -m http.server 8788` in the repo root → http://localhost:8788/tower-live.html → enter project URL + anon key, then **create your company** (signup). Click **+ Connect agent** and follow the wizard. Each agent is stamped with your org.
5. Bind a gateway to your org: set `GC_ORG_ID=<your org id>` (shown in the wizard's `.env` download) in `gate/.env`.
6. Verify isolation any time: `node gate/test-tenancy.js` → expect "TENANT ISOLATION HOLDS".

**Local agent (stdio):** the wizard's snippet is `claude mcp add ephor -e GC_AGENT_ID=<name> -- node <path>/gate/gateway.js`.

**Remote agents (hosted):** run `GC_ADMIN_KEY=<secret> npm run hosted` in `gate/` (defaults to port 8760). The wizard's remote mode provisions a token via `POST /connect` and hands you `claude mcp add ephor --transport http http://host:8760/mcp --header "Authorization: Bearer <token>"`. One gateway serves many agents; each token is its own identity with its own trust/budget/revocation.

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
