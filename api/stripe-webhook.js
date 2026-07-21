// Stripe webhook — keeps orgs.plan in sync with the subscription. The database
// (plan_limits + triggers) enforces whatever this writes.
//
// Stripe Dashboard → Webhooks → endpoint https://<your-app>.vercel.app/api/stripe-webhook
// Events: checkout.session.completed, customer.subscription.updated, customer.subscription.deleted
// Env: STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, SUPABASE_URL, SUPABASE_SERVICE_KEY

import Stripe from "stripe";
import { createClient } from "@supabase/supabase-js";
import { sendEmail, emailShell } from "./_email.js";

const PLAN_BLURB = {
  developer: "2 agents · 7-day retention · free forever",
  team: "10 agents · 90-day retention · Slack approvals · approvals-become-policy",
  business: "unlimited agents · 1-year retention · compliance exports (SOC 2 · ISO 42001) · SSO/SAML",
  enterprise: "unlimited retention · audit-chain attestations · self-host",
  starter: "3 agents · 30-day retention", // legacy
};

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
      if (org_id && plan) {
        await db.from("orgs").update({ plan, plan_status: "active", stripe_subscription_id: typeof o.subscription === "string" ? o.subscription : o.subscription?.id ?? null }).eq("id", org_id);
        // Welcome email to the buyer — a paying customer should never hear silence.
        const buyer = o.customer_details?.email;
        if (buyer) {
          const nice = plan[0].toUpperCase() + plan.slice(1);
          await sendEmail({
            to: buyer,
            subject: `Welcome to Ephor ${nice} 🎉`,
            html: emailShell({
              title: `You're on the ${nice} plan`,
              intro: `Thanks for upgrading — your new limits are live <b>right now</b>:<br><br><b>${PLAN_BLURB[plan] ?? plan}</b><br><br>Everything your agents do keeps flowing through the gate: risk-scored, policy-checked, human-approved when it matters, and recorded in your tamper-evident audit chain.<br><br>Hit reply if anything is unclear — a human reads this inbox.`,
              ctaText: "Open your Tower →",
              ctaUrl: "https://ephor.dev/tower-live.html",
            }),
          }).catch(() => {});
        }
      }
      break;
    }
    case "customer.subscription.updated": {
      const org_id = o.metadata?.org_id;
      if (org_id) {
        const patch = { plan_status: o.status };
        // Plan switches made in the Billing Portal change the price but NOT the
        // subscription metadata — derive the plan from the price id first.
        const priceId = o.items?.data?.[0]?.price?.id;
        const byPrice = {
          [(process.env.STRIPE_PRICE_STARTER ?? "").trim()]: "starter",
          [(process.env.STRIPE_PRICE_TEAM ?? "").trim()]: "team",
          [(process.env.STRIPE_PRICE_BUSINESS ?? "").trim()]: "business",
          [(process.env.STRIPE_PRICE_STARTER_YEARLY ?? "").trim()]: "starter",
          [(process.env.STRIPE_PRICE_TEAM_YEARLY ?? "").trim()]: "team",
          [(process.env.STRIPE_PRICE_BUSINESS_YEARLY ?? "").trim()]: "business",
        };
        const plan = byPrice[priceId] ?? o.metadata?.plan;
        if (plan && ["active", "trialing"].includes(o.status)) patch.plan = plan;
        await db.from("orgs").update(patch).eq("id", org_id);
      }
      break;
    }
    case "customer.subscription.deleted": {
      const org_id = o.metadata?.org_id;
      // Subscription gone → back to the free developer plan. Data is kept; the gate keeps working.
      if (org_id) await db.from("orgs").update({ plan: "developer", plan_status: "canceled", stripe_subscription_id: null }).eq("id", org_id);
      break;
    }
  }
  return new Response(JSON.stringify({ received: true }), { status: 200, headers: { "Content-Type": "application/json" } });
}
