// Shared transactional email sender — Resend (https://resend.com).
// Files starting with "_" in api/ are helpers, not routes.
//
// Env: RESEND_API_KEY (required to actually send)
//      EMAIL_FROM     e.g. "Ephor <hello@ephor.dev>" — the domain must be
//                     verified in Resend (DNS records) or sends are rejected.

export async function sendEmail({ to, subject, html, replyTo }) {
  const key = process.env.RESEND_API_KEY;
  if (!key) return { sent: false, reason: "RESEND_API_KEY not set" };
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: process.env.EMAIL_FROM || "Ephor <hello@ephor.dev>",
      to: [to], subject, html,
      ...(replyTo ? { reply_to: [replyTo] } : {}),
    }),
  }).catch((e) => ({ ok: false, statusText: e.message }));
  if (!r.ok) return { sent: false, reason: `resend ${r.status || ""} ${(await r.text?.().catch(() => "")) || r.statusText || ""}`.trim().slice(0, 300) };
  return { sent: true };
}

// Minimal branded shell that renders everywhere (no images, no external assets).
export function emailShell({ title, intro, ctaText, ctaUrl, footer }) {
  const btn = ctaUrl ? `<a href="${ctaUrl}" style="display:inline-block;background:#d94a17;color:#ffffff;text-decoration:none;font-weight:600;font-size:15px;padding:13px 28px;border-radius:9px;margin:22px 0 6px">${ctaText}</a>` : "";
  return `<!doctype html><html><body style="margin:0;padding:0;background:#f4f5f7">
  <div style="max-width:560px;margin:0 auto;padding:36px 20px;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#14181e">
    <div style="font-size:20px;font-weight:800;letter-spacing:-.01em;margin-bottom:26px">
      <span style="display:inline-block;width:12px;height:12px;background:#d94a17;border-radius:3px;margin-right:8px"></span>Ephor
    </div>
    <div style="background:#ffffff;border:1px solid #e5e8ec;border-radius:14px;padding:30px 32px">
      <h1 style="margin:0 0 14px;font-size:21px;letter-spacing:-.01em">${title}</h1>
      <div style="font-size:15px;line-height:1.65;color:#4a5462">${intro}</div>
      ${btn}
    </div>
    <div style="font-size:12px;color:#8791a0;padding:18px 6px 0;line-height:1.6">${footer || "Ephor — the identity and policy layer for AI agents. Your credentials never leave your infrastructure. · <a href='https://ephor.dev' style='color:#8791a0'>ephor.dev</a>"}</div>
  </div></body></html>`;
}
