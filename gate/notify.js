// GroundControl approval notifications — Slack & Microsoft Teams.
//
// When the gate parks an action in the clearance queue (HOLD), approvers get
// pinged where they actually live. Fire-and-forget: a down webhook must never
// block or fail the gate — the console queue remains the source of truth.
//
//   SLACK_WEBHOOK_URL  incoming webhook of your Slack app. If the app also has
//                      Interactivity enabled and pointed at <console>/api/slack,
//                      the message's Approve/Deny buttons work right from Slack.
//   TEAMS_WEBHOOK_URL  a Teams Workflows ("post to a channel when a webhook
//                      request is received") URL — gets an Adaptive Card with a
//                      deep link to the console queue.
//   GC_CONSOLE_URL     public URL of the Tower console (for the links).

const post = (url, body) =>
  fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })
    .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); });

export function createNotifier({ slackUrl, teamsUrl, consoleUrl, log = () => {} } = {}) {
  const enabled = !!(slackUrl || teamsUrl);

  function slackBlocks(h) {
    const facts = [
      `*Agent:* ${h.agent}`, `*System:* ${h.server}`,
      `*Risk:* ${h.risk} (${h.score ?? "—"}/100)`, `*Held by:* ${h.policy ?? "policy"}`,
    ].join("   ·   ");
    const blocks = [
      { type: "header", text: { type: "plain_text", text: "⚠️ Clearance requested", emoji: true } },
      { type: "section", text: { type: "mrkdwn", text: `\`${h.cmd}\`` } },
      { type: "context", elements: [{ type: "mrkdwn", text: facts }] },
    ];
    if (h.reason) blocks.push({ type: "context", elements: [{ type: "mrkdwn", text: `*Agent's reasoning:* ${h.reason}` }] });
    if (h.factors?.length) blocks.push({ type: "context", elements: [{ type: "mrkdwn", text: `*Why risk ${h.score}:* ${h.factors.join(" · ")}` }] });
    const actions = {
      type: "actions", block_id: "gc_decision",
      elements: [
        { type: "button", style: "primary", action_id: "gc_approve", value: h.id, text: { type: "plain_text", text: "Approve & execute" }, confirm: { title: { type: "plain_text", text: "Approve this action?" }, text: { type: "mrkdwn", text: `\`${h.cmd.slice(0, 140)}\`` }, confirm: { type: "plain_text", text: "Approve" }, deny: { type: "plain_text", text: "Back" } } },
        { type: "button", style: "danger", action_id: "gc_deny", value: h.id, text: { type: "plain_text", text: "Deny" } },
      ],
    };
    if (consoleUrl) actions.elements.push({ type: "button", action_id: "gc_open", url: consoleUrl, text: { type: "plain_text", text: "Open console" } });
    blocks.push(actions);
    return { text: `Clearance requested: ${h.agent} → ${h.cmd}`, blocks };
  }

  function teamsCard(h) {
    const body = [
      { type: "TextBlock", size: "Medium", weight: "Bolder", text: "⚠️ GroundControl — clearance requested" },
      { type: "TextBlock", text: h.cmd, fontType: "Monospace", wrap: true },
      { type: "FactSet", facts: [
        { title: "Agent", value: h.agent }, { title: "System", value: h.server },
        { title: "Risk", value: `${h.risk} (${h.score ?? "—"}/100)` }, { title: "Held by", value: h.policy ?? "policy" },
        ...(h.reason ? [{ title: "Reasoning", value: h.reason }] : []),
      ] },
      { type: "TextBlock", text: "Approve or deny from the Tower console — the waiting agent gets the verdict within ~2 s.", isSubtle: true, wrap: true },
    ];
    const card = { type: "AdaptiveCard", version: "1.4", $schema: "http://adaptivecards.io/schemas/adaptive-card.json", body };
    if (consoleUrl) card.actions = [{ type: "Action.OpenUrl", title: "Open clearance queue", url: consoleUrl }];
    return { type: "message", attachments: [{ contentType: "application/vnd.microsoft.card.adaptive", content: card }] };
  }

  // h = { id, agent, server, cmd, risk, score, factors, reason, policy }
  // over = { slackUrl, teamsUrl } — per-org webhooks ("Add to Slack") beat the env defaults.
  function notifyHold(h, over = {}) {
    const s = over.slackUrl ?? slackUrl, t = over.teamsUrl ?? teamsUrl;
    if (s) post(s, slackBlocks(h)).catch((e) => log(`slack notify failed: ${e.message}`));
    if (t) post(t, teamsCard(h)).catch((e) => log(`teams notify failed: ${e.message}`));
  }

  // Follow-up once the hold is resolved (webhooks can't edit, so post a short update).
  function notifyDecision(h, verdict, by, over = {}) {
    const s = over.slackUrl ?? slackUrl, t = over.teamsUrl ?? teamsUrl;
    const icon = verdict === "approved" ? "✅" : verdict === "denied" ? "⛔" : "⌛";
    const line = `${icon} ${verdict.toUpperCase()} (${by}) — ${h.agent}: \`${h.cmd}\``;
    if (s) post(s, { text: line }).catch((e) => log(`slack notify failed: ${e.message}`));
    if (t) post(t, { type: "message", attachments: [{ contentType: "application/vnd.microsoft.card.adaptive", content: { type: "AdaptiveCard", version: "1.4", $schema: "http://adaptivecards.io/schemas/adaptive-card.json", body: [{ type: "TextBlock", wrap: true, text: `${icon} **${verdict.toUpperCase()}** (${by}) — ${h.agent}: ${h.cmd}` }] } }] }).catch((e) => log(`teams notify failed: ${e.message}`));
  }

  return { enabled, notifyHold, notifyDecision };
}
