// Stripe Checkout — a logged-in console user upgrades their org's plan.
//
// POST { plan: "starter" | "team" | "business" }  with  Authorization: Bearer <supabase user JWT>
// → { url } to redirect the browser to Stripe Checkout.
//
// Env: STRIPE_SECRET_KEY, STRIPE_PRICE_STARTER, STRIPE_PRICE_TEAM, STRIPE_PRICE_BUSINESS,
//      SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_KEY

import Stripe from "stripe";
import { createClient } from "@supabase/supabase-js";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...CORS } });

export function OPTIONS() { return new Response(null, { status: 204, headers: CORS }); }

export async function POST(request) {
  const PRICES = {
    starter: process.env.STRIPE_PRICE_STARTER,
    team: process.env.STRIPE_PRICE_TEAM,
    business: process.env.STRIPE_PRICE_BUSINESS,
  };
  const { plan } = await request.json().catch(() => ({}));
  if (!PRICES[plan]) return json({ error: "unknown plan" }, 400);
  if (!process.env.STRIPE_SECRET_KEY || !PRICES[plan].startsWith("price_")) return json({ error: "billing not configured (set STRIPE_* env vars)" }, 500);

  // Who is asking? Verify the Supabase user JWT, then resolve their org.
  const jwt = (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
  const anon = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY, { auth: { persistSession: false } });
  const { data: { user } = {} } = await anon.auth.getUser(jwt);
  if (!user) return json({ error: "sign in first" }, 401);

  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const { data: mem } = await db.from("memberships").select("org_id, role").eq("user_id", user.id).limit(1).maybeSingle();
  if (!mem) return json({ error: "no company found for this account" }, 403);
  if (!["owner", "admin"].includes(mem.role)) return json({ error: "only an owner or admin can change the plan" }, 403);
  const { data: org } = await db.from("orgs").select("*").eq("id", mem.org_id).single();

  const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
  let customer = org.stripe_customer_id;
  if (!customer) {
    const c = await stripe.customers.create({ email: user.email, name: org.name, metadata: { org_id: org.id } });
    customer = c.id;
    await db.from("orgs").update({ stripe_customer_id: customer }).eq("id", org.id);
  }

  const origin = request.headers.get("origin") || `https://${request.headers.get("host")}`;
  const session = await stripe.checkout.sessions.create({
    mode: "subscription",
    customer,
    line_items: [{ price: PRICES[plan], quantity: 1 }],
    metadata: { org_id: org.id, plan },
    subscription_data: { metadata: { org_id: org.id, plan } },
    allow_promotion_codes: true,
    success_url: `${origin}/tower-live.html?billing=success`,
    cancel_url: `${origin}/tower-live.html?billing=cancelled`,
  });
  return json({ url: session.url });
}
