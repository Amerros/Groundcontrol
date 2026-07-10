// Team invites — add teammates by email, seats enforced per plan (the DB
// trigger in schema-v6.sql is the wall; this endpoint gives friendly errors).
//
//   POST   { email, role? }   Authorization: Bearer <user JWT>
//     → invites (Supabase sends the email) or, if the account already exists,
//       adds them to the org directly.
//   DELETE { user_id }        Authorization: Bearer <user JWT>
//     → removes a member. Owners can remove anyone but themselves;
//       admins can remove operators/viewers.
//
// Env: SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_KEY
// Supabase setup (once): Auth → URL Configuration → add
//   https://<your-app>.vercel.app/tower-live.html  to Redirect URLs.

import { createClient } from "@supabase/supabase-js";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "POST, DELETE, OPTIONS",
};
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...CORS } });
export function OPTIONS() { return new Response(null, { status: 204, headers: CORS }); }

const SEATS = { trial: 3, starter: 2, team: 10, business: null, enterprise: null };
const ROLES = ["admin", "operator", "viewer"]; // 'owner' is never grantable via invite

async function caller(request, db) {
  const jwt = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
  const anon = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY, { auth: { persistSession: false } });
  const { data: { user } = {} } = await anon.auth.getUser(jwt);
  if (!user) return { err: json({ error: "sign in first" }, 401) };
  const { data: mem } = await db.from("memberships").select("org_id, role").eq("user_id", user.id).limit(1).maybeSingle();
  if (!mem) return { err: json({ error: "no company found for this account" }, 403) };
  if (!["owner", "admin"].includes(mem.role)) return { err: json({ error: "only an owner or admin can manage the team" }, 403) };
  return { user, mem };
}

async function findUserByEmail(db, email) {
  // admin API has no direct email filter — page through (fine at this scale)
  for (let page = 1; page <= 10; page++) {
    const { data, error } = await db.auth.admin.listUsers({ page, perPage: 200 });
    if (error || !data?.users?.length) return null;
    const hit = data.users.find((u) => (u.email || "").toLowerCase() === email);
    if (hit) return hit;
    if (data.users.length < 200) return null;
  }
  return null;
}

export async function POST(request) {
  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const { err, user, mem } = await caller(request, db);
  if (err) return err;

  const body = await request.json().catch(() => ({}));
  const email = String(body.email || "").trim().toLowerCase();
  const role = ROLES.includes(body.role) ? body.role : "operator";
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: "enter a valid email address" }, 400);

  // seat check (friendly version of the DB trigger)
  const { data: org } = await db.from("orgs").select("plan").eq("id", mem.org_id).single();
  const lim = SEATS[org?.plan ?? "trial"];
  const { count } = await db.from("memberships").select("user_id", { count: "exact", head: true }).eq("org_id", mem.org_id);
  if (lim != null && (count ?? 0) >= lim)
    return json({ error: `Seat limit reached — the ${org.plan} plan includes ${lim} seats. Upgrade to invite more teammates.` }, 403);

  const origin = new URL(request.url).origin;
  let invitee = null, sent = false;
  const { data: inv, error: invErr } = await db.auth.admin.inviteUserByEmail(email, { redirectTo: `${origin}/tower-live.html` });
  if (!invErr && inv?.user) { invitee = inv.user; sent = true; }
  else {
    invitee = await findUserByEmail(db, email); // already registered → add directly
    if (!invitee) return json({ error: `couldn't invite ${email}: ${invErr?.message || "unknown error"}` }, 500);
  }

  const { error: memErr } = await db.from("memberships").insert({ org_id: mem.org_id, user_id: invitee.id, role, email, invited_by: user.id });
  if (memErr) {
    if (/duplicate|unique/i.test(memErr.message)) return json({ error: `${email} is already a member of this company` }, 409);
    return json({ error: memErr.message }, memErr.message.includes("Seat limit") ? 403 : 500);
  }
  return json({ ok: true, email, role, emailed: sent, note: sent ? "invite email sent — they set a password and land in your Tower" : "existing account added — they can sign in right away" });
}

export async function DELETE(request) {
  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const { err, user, mem } = await caller(request, db);
  if (err) return err;

  const body = await request.json().catch(() => ({}));
  const target = String(body.user_id || "");
  if (!target) return json({ error: "user_id required" }, 400);
  if (target === user.id) return json({ error: "you can't remove yourself — transfer ownership first" }, 400);

  const { data: victim } = await db.from("memberships").select("role, email").eq("org_id", mem.org_id).eq("user_id", target).maybeSingle();
  if (!victim) return json({ error: "not a member of your company" }, 404);
  if (victim.role === "owner") return json({ error: "the owner can't be removed" }, 403);
  if (mem.role === "admin" && victim.role === "admin") return json({ error: "only the owner can remove an admin" }, 403);

  const { error: delErr } = await db.from("memberships").delete().eq("org_id", mem.org_id).eq("user_id", target);
  if (delErr) return json({ error: delErr.message }, 500);
  return json({ ok: true, removed: victim.email || target });
}
