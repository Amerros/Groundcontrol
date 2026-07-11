// Gateway keys — org-scoped credentials for self-hosted gates.
//
//   POST /api/gateway-key    Authorization: Bearer <user JWT>  (owner/admin)
//     → { key, org_id }  a long-lived JWT with claim gw_org=<org>, signed with
//       the project's JWT secret. RLS (schema-v8) confines it to that org.
//
// This is what lets customers run the gate on THEIR machines without ever
// seeing the service_role key. Revoke by rotating the project JWT secret
// (nuclear) or per-agent via token revocation (normal path).
//
// Env: SUPABASE_JWT_SECRET (Supabase → Settings → API → JWT Secret),
//      SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_KEY

import { createHmac } from "node:crypto";
import { createClient } from "@supabase/supabase-js";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...CORS } });
export function OPTIONS() { return new Response(null, { status: 204, headers: CORS }); }

const b64u = (buf) => Buffer.from(buf).toString("base64url");
function mintKey(orgId, secret) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64u(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64u(JSON.stringify({
    role: "authenticated", iss: "ephor-gateway-key", sub: `gw:${orgId}`,
    gw_org: orgId, iat: now, exp: now + 10 * 365 * 24 * 3600,
  }));
  const sig = b64u(createHmac("sha256", secret).update(`${header}.${payload}`).digest());
  return `${header}.${payload}.${sig}`;
}

export async function POST(request) {
  if (!process.env.SUPABASE_JWT_SECRET) return json({ error: "SUPABASE_JWT_SECRET is not set on the deployment (Supabase → Settings → API → JWT Secret; add in Vercel, then redeploy)" }, 500);

  const jwt = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
  const anon = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY, { auth: { persistSession: false } });
  const { data: { user } = {} } = await anon.auth.getUser(jwt);
  if (!user) return json({ error: "sign in first" }, 401);

  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const { data: mem } = await db.from("memberships").select("org_id, role").eq("user_id", user.id).limit(1).maybeSingle();
  if (!mem) return json({ error: "no company found for this account" }, 403);
  if (!["owner", "admin"].includes(mem.role)) return json({ error: "only an owner or admin can issue gateway keys" }, 403);

  return json({ key: mintKey(mem.org_id, process.env.SUPABASE_JWT_SECRET), org_id: mem.org_id });
}
