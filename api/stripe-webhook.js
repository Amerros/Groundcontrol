// Stripe webhook — keeps orgs.plan in sync with the subscription. The database
// (plan_limits + triggers) enforces whatever this writes.
//
// Stripe Dashboard → Webhooks → endpoint https://<your-app>.vercel.app/api/stripe-webhook
// Events: checkout.session.completed, customer.subscription.updated, customer.subscription.deleted
// Env: STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, SUPABASE_URL, SUPABASE_SERVICE_KEY

import Stripe from "stripe";
import { createClient } from "@supabase/supabase-js";

export async function POST(request) {
  const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
  const raw = await request.text();
  let event;
  try {
    event = await stripe.webhooks.constructEventAsync(raw, request.headers.get("stripe-signature"), process.env.STRIPE_WEBHOOK_SECRET);
  } catch (e) {
    return new Response(`signature verification failed: ${e.message}`, { status: 400 });
  }

  const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY, { auth: { persistSession: false } });
  const o = event.data.object;

  switch (event.type) {
    case "checkout.session.completed": {
      const { org_id, plan } = o.metadata ?? {};
      if (org_id && plan) await db.from("orgs").update({ plan, plan_status: "active", stripe_subscription_id: typeof o.subscription === "string" ? o.subscription : o.subscription?.id ?? null }).eq("id", org_id);
      break;
    }
    case "customer.subscription.updated": {
      const org_id = o.metadata?.org_id;
      if (org_id) {
        const patch = { plan_status: o.status };
        if (o.metadata?.plan && ["active", "trialing"].includes(o.status)) patch.plan = o.metadata.plan;
        await db.from("orgs").update(patch).eq("id", org_id);
      }
      break;
    }
    case "customer.subscription.deleted": {
      const org_id = o.metadata?.org_id;
      // Subscription gone → back to trial limits. Data is kept; the gate keeps working.
      if (org_id) await db.from("orgs").update({ plan: "trial", plan_status: "canceled", stripe_subscription_id: null }).eq("id", org_id);
      break;
    }
  }
  return new Response(JSON.stringify({ received: true }), { status: 200, headers: { "Content-Type": "application/json" } });
}
