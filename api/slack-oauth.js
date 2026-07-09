// "Add to Slack" — one-click, per-org Slack connection.
//
//   POST /api/slack-oauth   (Authorization: Bearer <supabase user JWT>)
//     → { url }  the Slack consent screen for THIS user's org (signed state)
//   GET  /api/slack-oauth?code=…&state=…
//     ← Slack redirects back here; we exchange the code, store the channel
//       webhook on the org row, post a hello message, bounce to the console.
//
// Slack app setup (once, by the vendor): OAuth & Permissions → Redirect URLs →
// https://<your-app>.vercel.app/api/slack-oauth, and Incoming Webhooks → On.
// Env: SLACK_CLIENT_ID, SLACK_CLIENT_SECRET, SUPABASE_URL, SUPABASE_ANON_KEY,
//      SUPABASE_SERVICE_KEY

import { createHmac, timingSafeEqual } from "node:crypto";
import { createClient } from "@supabase/supabase-js";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...CORS } });
export function OPTIONS() { return new Response(null, { status: 204, headers: CORS }); }

// State ties the round-trip to one org and expires in 10 min — nobody can
// replay a redirect to attach their Slack channel to someone else's org.
const stateSecret = () => process.env.SLACK_CLIENT_SECRET;
const hmac = (s) => createHmac("sha256", stateSecret()).update(s).digest("hex");
const makeState = (orgId) => { const p = `${orgId}.${Date.now() + 10 * 60e3}`; return `${p}.${hmac(p)}`; };
function verifyState(state) {
  const [org, exp, sig] = String(state ?? "").split(".");
  if (!org || !exp || !sig || Date.now() > Number(exp)) return null;
  try { return timingSafeEqual(Buffer.from(hmac(`${org}.${exp}`)), Buffer.from(sig)) ? org : null; } catch { return null; }
}

export async function POST(request) {
  if (!process.env.SLACK_CLIENT_ID || !process.env.SLACK_CLIENT_SECRET) return json({ error: "Slack app not configured (set SLACK_CLIENT_ID / SLACK_CLIENT_SECRET)" }, 500);
  const jwt = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
  const anon = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY, { auth: { persistSession: false } });
  const { data: { user } = {} } = await anon.auth.getUser(jwt);
  if (!user) return json({ error: "sign in first" }, 401);
  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const { data: mem } = await db.from("memberships").select("org_id, role").eq("user_id", user.id).limit(1).maybeSingle();
  if (!mem) return json({ error: "no company found for this account" }, 403);
  if (!["owner", "admin"].includes(mem.role)) return json({ error: "only an owner or admin can connect Slack" }, 403);

  const origin = new URL(request.url).origin;
  const url = "https://slack.com/oauth/v2/authorize" +
    `?client_id=${encodeURIComponent(process.env.SLACK_CLIENT_ID)}` +
    "&scope=incoming-webhook" +
    `&redirect_uri=${encodeURIComponent(`${origin}/api/slack-oauth`)}` +
    `&state=${encodeURIComponent(makeState(mem.org_id))}`;
  return json({ url });
}

export async function GET(request) {
  const u = new URL(request.url);
  const back = (q) => new Response(null, { status: 302, headers: { Location: `${u.origin}/tower-live.html?${q}` } });

  if (u.searchParams.get("error")) return back("slack=" + encodeURIComponent(u.searchParams.get("error"))); // user hit Cancel
  const orgId = verifyState(u.searchParams.get("state"));
  if (!orgId) return back("slack=state_invalid_or_expired");

  const res = await fetch("https://slack.com/api/oauth.v2.access", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code: u.searchParams.get("code") ?? "",
      client_id: process.env.SLACK_CLIENT_ID,
      client_secret: process.env.SLACK_CLIENT_SECRET,
      redirect_uri: `${u.origin}/api/slack-oauth`,
    }),
  }).then((r) => r.json()).catch(() => ({ ok: false, error: "exchange_failed" }));
  if (!res.ok || !res.incoming_webhook?.url) return back("slack=" + encodeURIComponent(res.error || "no_webhook"));

  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const hook = res.incoming_webhook;
  const { error } = await db.from("orgs").update({ slack_webhook_url: hook.url, slack_channel: hook.channel ?? null }).eq("id", orgId);
  if (error) return back("slack=" + encodeURIComponent(error.message));

  await fetch(hook.url, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text: "✅ GroundControl connected — clearance requests from your agents will appear here with Approve/Deny buttons." }),
  }).catch(() => {});
  return back("slack=connected&channel=" + encodeURIComponent(hook.channel ?? ""));
}
