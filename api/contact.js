// Contact form — emails submissions to your inbox via Resend.
//
//   POST { name, email, company?, message, website? }   (no auth — public form)
//     website is a honeypot: if a bot fills it, we 200 silently and drop it.
//
// Env: RESEND_API_KEY, EMAIL_FROM, CONTACT_TO (defaults to hello@ephor.dev)

import { sendEmail, emailShell } from "./_email.js";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...CORS } });
export function OPTIONS() { return new Response(null, { status: 204, headers: CORS }); }
const esc = (s) => String(s ?? "").replace(/[<>&]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;" }[c]));

export async function POST(request) {
  const b = await request.json().catch(() => ({}));
  if (b.website) return json({ ok: true });                       // honeypot → silently drop bots
  const name = String(b.name || "").trim().slice(0, 120);
  const email = String(b.email || "").trim().toLowerCase().slice(0, 200);
  const company = String(b.company || "").trim().slice(0, 160);
  const message = String(b.message || "").trim().slice(0, 4000);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: "enter a valid email" }, 400);
  if (message.length < 5) return json({ error: "add a short message" }, 400);

  const to = process.env.CONTACT_TO || "hello@ephor.dev";
  const mail = await sendEmail({
    to, replyTo: email,
    subject: `Ephor contact — ${name || email}${company ? " · " + company : ""}`,
    html: emailShell({
      title: "New contact form submission",
      intro: `<b>${esc(name) || "—"}</b> &lt;${esc(email)}&gt;${company ? " · <b>" + esc(company) + "</b>" : ""}<br><br>${esc(message).replace(/\n/g, "<br>")}<br><br><span style="color:#8791a0">Reply to this email to answer them directly.</span>`,
    }),
  });
  if (!mail.sent) return json({ error: `couldn't send (${mail.reason}) — set RESEND_API_KEY + EMAIL_FROM in Vercel` }, 500);
  return json({ ok: true });
}
