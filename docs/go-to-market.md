# GroundControl — go-to-market kit

Goal: **10 design partners in 30 days**, first paid pilot in 90. Revenue comes from conversations, not features. Everything below is copy-paste ready.

## Who to target (in order)

1. **Platform / DevOps engineers at 50–500-person companies** already experimenting with Claude Code, Cursor agents, or MCP — they feel the pain personally and can champion internally.
2. **Security engineers** at companies announcing "AI agent" initiatives on LinkedIn — they're the budget.
3. **Founders of agent startups** (LangGraph/CrewAI shops) — they need a governance story to close *their* enterprise deals. GroundControl becomes their answer to the security questionnaire.

Find them: search LinkedIn for "platform engineer" + posts mentioning "AI agents production", K8s/MCP-adjacent Discord/Slack communities (Kubernetes Slack #ai, MCP Discord), HN "Ask HN" threads about agent safety.

## The LinkedIn launch post (v1 — post this week, don't wait)

> I gave an AI agent kubectl access. Then I built the thing that stops it from deleting production.
>
> Every company is about to have the same problem: agents are autonomous and non-deterministic, and nobody can answer "what exactly did the agent do, and who said it could?"
>
> So I built GroundControl — the identity & policy layer for AI agents:
>
> → every action risk-scored (0–100, with named factors)
> → reads auto-clear in ms; destructive ops wait for one-click human approval
> → instant revocation + a global kill switch
> → every action in a tamper-evident audit chain you can re-verify cryptographically
>
> [30-second video: agent tries `kubectl delete deployment` → HOLD → denied from the console → agent receives a structured refusal]
>
> It gates any MCP agent against any system — Kubernetes is just the first integration.
>
> If your team is putting agents anywhere near production, I'm taking 10 design partners: I'll onboard you personally, you tell me what's missing. DM me or try the live demo (link in comments).

Post the demo link + repo in the first comment (LinkedIn punishes links in the body).

## The DM template (after they like/comment or fit the ICP)

> Hey {name} — saw you're working with {agents/K8s/MCP} at {company}. Quick question, genuinely researching: if an AI agent had production credentials tomorrow, what's the first thing that would worry you?
>
> I'm building a gate for exactly that (risk-scored approvals + tamper-evident audit for agent actions). Looking for a handful of design partners to shape it — free while we build together, I onboard you personally. Worth 20 minutes?

Rule: ask about *their* pain first. Never open with the product.

## The 2-week validation sprint (do this before building anything else)

- Days 1–2: post the launch post; DM 20 people from the ICP list.
- Days 3–10: 20-minute calls. One question matters: *"How do you control what your agents can do today?"* If they say "we don't, it scares us" → offer design partnership on the spot.
- Days 11–14: tally. 15+/20 name approvals/audit/visibility unprompted → double down. Fragmented answers → reposition before writing more code.

## Pricing posture (already on the site)

- Closed source, so the trust-builder is the **free 14-day pilot with personal onboarding** — you set up the gate with them on one real workflow. The live demo + the in-browser audit-chain verification carry the credibility the code would have.
- Starter $199/mo · Team $499/mo · Business $1,499/mo · Enterprise custom.
- **Design partners: free for 6 months, then 50% founding discount for life.** Never free forever — a $0 pilot that stays $0 is a hobby, not a customer.
- Don't price per user. Price on agents, retention, and compliance features.

## What NOT to build until a design partner asks

Sandbox orchestration UI, multi-cluster fleet views, SSO, Terraform/AWS connectors, billing pages. The MVP that closes pilots is: gateway + policies + approvals + Slack notification + audit chain. Slack approval is the only near-term build that directly helps sales (approvers live there).

## The demo video script (record once, reuse everywhere)

1. (0:00) Tower console open, feed streaming. "These are AI agents working — every action scored and recorded."
2. (0:08) Terminal: agent asks to `delete deployment payments-api`. Queue pings: **risk 85 — destructive +50, production namespace +15**.
3. (0:15) Click Deny. Terminal shows the structured refusal the agent receives.
4. (0:22) Click "Verify audit chain" → "intact, N events." "Cryptographically provable to your auditor."
5. (0:28) "GroundControl. Free pilot for early teams. Link below."
