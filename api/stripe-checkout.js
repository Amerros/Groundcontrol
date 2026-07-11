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
  const { plan, interval: rawInterval } = await request.json().catch(() => ({}));
  const interval = rawInterval === "year" ? "year" : "month";
  const suffix = interval === "year" ? "_YEARLY" : "";
  const PRICES = {
    starter: (process.env["STRIPE_PRICE_STARTER" + suffix] ?? "").trim(),
    team: (process.env["STRIPE_PRICE_TEAM" + suffix] ?? "").trim(),
    business: (process.env["STRIPE_PRICE_BUSINESS" + suffix] ?? "").trim(),
  };
  if (!(plan in PRICES)) return json({ error: `unknown plan "${plan}"` }, 400);
  // Say exactly what's missing — "billing broken" with no reason costs a debugging session.
  const envName = "STRIPE_PRICE_" + plan.toUpperCase() + suffix;
  if (!process.env.STRIPE_SECRET_KEY) return json({ error: "STRIPE_SECRET_KEY is not set on the deployment (add it in Vercel, then REDEPLOY — env vars only apply to new deployments)" }, 500);
  if (!PRICES[plan]) return json({ error: `${envName} is not set on the deployment (create the product in Stripe, copy its price id, add the env var in Vercel, then redeploy)` }, 500);
  if (!PRICES[plan].startsWith("price_")) return json({ error: `${envName} is "${PRICES[plan].slice(0, 14)}…" — that's not a Stripe price id. Use the id starting with "price_" from the product's pricing section (not the product id or a payment link)` }, 500);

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

  // Already subscribed? Never create a second subscription (double-billing) —
  // send them to the Stripe Billing Portal to switch plans / cancel instead.
  if (org.stripe_subscription_id && ["active", "trialing", "past_due"].includes(org.plan_status)) {
    const portal = await stripe.billingPortal.sessions.create({ customer, return_url: `${origin}/tower-live.html?billing=success` });
    return json({ url: portal.url });
  }

  const session = await stripe.checkout.sessions.create({
    mode: "subscription",
    customer,
    line_items: [{ price: PRICES[plan], quantity: 1 }],
    metadata: { org_id: org.id, plan, interval },
    subscription_data: { metadata: { org_id: org.id, plan, interval } },
    allow_promotion_codes: true,
    success_url: `${origin}/tower-live.html?billing=success`,
    cancel_url: `${origin}/tower-live.html?billing=cancelled`,
  });
  return json({ url: session.url });
}
