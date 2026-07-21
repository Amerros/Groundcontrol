// Retention enforcement — Vercel Cron hits this daily (see vercel.json) and it
// deletes each org's `actions` rows older than its plan's retention window
// (7d developer · 90d team/trial · 1yr business · ~10yr enterprise —
// supabase/schema-v9.sql plan_limits).
// The tamper-evident audit chain is never pruned: deleting links would break
// verification, and it's the thing auditors rely on.
//
// Env: CRON_SECRET (Vercel sends it as Authorization: Bearer automatically),
//      SUPABASE_URL, SUPABASE_SERVICE_KEY

import { createClient } from "@supabase/supabase-js";

export async function GET(request) {
  if (!process.env.CRON_SECRET) return new Response("CRON_SECRET not configured", { status: 500 });
  if (request.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) return new Response("unauthorized", { status: 401 });

  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const { data, error } = await db.rpc("purge_expired_actions");
  if (error) return new Response(JSON.stringify({ error: error.message }), { status: 500, headers: { "Content-Type": "application/json" } });
  return new Response(JSON.stringify({ ok: true, purged: data }), { status: 200, headers: { "Content-Type": "application/json" } });
}
