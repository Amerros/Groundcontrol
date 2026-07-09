// Slack interactivity endpoint — makes the Approve/Deny buttons in the gate's
// Slack notification actually decide the held action.
//
// Slack app setup: Interactivity & Shortcuts → Request URL → https://<your-app>.vercel.app/api/slack
// Env: SLACK_SIGNING_SECRET, SUPABASE_URL, SUPABASE_SERVICE_KEY
//
// Flow: button click → Slack POSTs a signed payload here → we flip the action
// row in Supabase (only if it's still on hold) → the waiting gate picks the
// verdict up within ~2 s and appends the decision to the org's audit chain,
// exactly as if it was decided in the console.

import { createHmac, timingSafeEqual } from "node:crypto";
import { createClient } from "@supabase/supabase-js";

function validSignature(raw, ts, sig, secret) {
  if (!ts || !sig || Math.abs(Date.now() / 1000 - Number(ts)) > 300) return false; // no replays
  const mine = "v0=" + createHmac("sha256", secret).update(`v0:${ts}:${raw}`).digest("hex");
  try { return timingSafeEqual(Buffer.from(mine), Buffer.from(sig)); } catch { return false; }
}

export async function POST(request) {
  const secret = process.env.SLACK_SIGNING_SECRET;
  if (!secret) return new Response("SLACK_SIGNING_SECRET not configured", { status: 500 });

  const raw = await request.text();
  if (!validSignature(raw, request.headers.get("x-slack-request-timestamp"), request.headers.get("x-slack-signature"), secret))
    return new Response("bad signature", { status: 401 });

  const payload = JSON.parse(new URLSearchParams(raw).get("payload") ?? "{}");
  if (payload.type !== "block_actions") return new Response("", { status: 200 });
  const action = (payload.actions ?? [])[0];
  if (!action || !["gc_approve", "gc_deny"].includes(action.action_id)) return new Response("", { status: 200 });

  const approve = action.action_id === "gc_approve";
  const who = payload.user?.username || payload.user?.name || "slack user";
  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });

  // Only a still-held action can be decided — a second click or an expired hold is a no-op.
  const { data, error } = await db.from("actions")
    .update({ verdict: approve ? "approved" : "denied", actor: "human", decided_at: new Date().toISOString() })
    .eq("id", action.value).eq("verdict", "hold").select("id, cmd, agent_id");

  let line;
  if (error) line = `⚠️ Decision failed: ${error.message}`;
  else if (!data?.length) line = `⌛ Too late — this action was already decided or the hold expired.`;
  else line = `${approve ? "✅ *APPROVED*" : "⛔ *DENIED*"} by @${who} — ${data[0].agent_id}: \`${data[0].cmd}\`\n_The gate ${approve ? "is executing it now" : "sent the agent a structured refusal"}; recorded in the audit chain._`;

  // Replace the original message so the channel sees the outcome (and the buttons disappear).
  if (payload.response_url) {
    await fetch(payload.response_url, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ replace_original: !!data?.length, response_type: "in_channel", text: line }),
    }).catch(() => {});
  }
  return new Response("", { status: 200 });
}
