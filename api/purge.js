// Daily maintenance cron — Vercel Cron hits this once a day (see vercel.json).
// Two jobs, in order:
//   1. purge_expired_actions() — delete each org's `actions` rows past its plan's
//      retention window (7d developer · 90d team/trial · 1yr business · ~10yr
//      enterprise — supabase/schema-v9.sql plan_limits). The tamper-evident audit
//      chain is NEVER pruned — deleting links would break verification.
//   2. expire_trials() — companies whose 7-day pilot has run out drop to the free
//      `developer` plan (supabase/schema-v10.sql). We email each owner so nobody
//      hits a shrunk limit without warning. Best-effort: email failures never fail
//      the cron. Purge runs first so the expiring org still gets one last day at
//      its trial retention before the free-tier window applies.
//
// Env: CRON_SECRET (Vercel sends it as Authorization: Bearer automatically),
//      SUPABASE_URL, SUPABASE_SERVICE_KEY, RESEND_API_KEY + EMAIL_FROM (for notices)

import { createClient } from "@supabase/supabase-js";
import { sendEmail, emailShell } from "./_email.js";

export async function GET(request) {
  if (!process.env.CRON_SECRET) return new Response("CRON_SECRET not configured", { status: 500 });
  if (request.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) return new Response("unauthorized", { status: 401 });

  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });

  // 1. retention purge
  const { data: purged, error } = await db.rpc("purge_expired_actions");
  if (error) return new Response(JSON.stringify({ error: error.message }), { status: 500, headers: { "Content-Type": "application/json" } });

  // 2. expire finished pilots → free plan, then notify owners (best-effort)
  let expired = [];
  const { data: exp, error: expErr } = await db.rpc("expire_trials");
  if (!expErr && Array.isArray(exp)) {
    expired = exp;
    for (const { org_id } of exp) {
      try {
        const { data: org } = await db.from("orgs").select("name").eq("id", org_id).maybeSingle();
        const { data: owner } = await db.from("memberships").select("user_id").eq("org_id", org_id).eq("role", "owner").limit(1).maybeSingle();
        if (!owner?.user_id) continue;
        const { data: u } = await db.auth.admin.getUserById(owner.user_id);
        const email = u?.user?.email;
        if (!email) continue;
        await sendEmail({
          to: email,
          subject: "Your Ephor pilot has ended — you're on the free plan now",
          html: emailShell({
            title: "Your 7-day pilot has ended",
            intro: `Your company <b>${org?.name || "on Ephor"}</b> has moved to the <b>free Developer plan</b>. Nothing was deleted and your gate keeps running — your limits are now <b>2 agents · 7-day action retention</b>, and Slack approvals + compliance exports pause until you upgrade.<br><br>Your full audit chain is intact. Want the pilot's headroom back — more agents, longer retention, Slack approvals? Upgrade any time from the Plan tab; it takes effect on the next action.`,
            ctaText: "Open your Tower →",
            ctaUrl: "https://ephor.dev/tower-live.html",
          }),
        }).catch(() => {});
      } catch { /* never let a notification failure fail the cron */ }
    }
  }

  return new Response(JSON.stringify({ ok: true, purged, expired: expired.length, expireError: expErr?.message ?? null }), {
    status: 200, headers: { "Content-Type": "application/json" },
  });
}
