// SIEM / log streaming — forward every audit event to the customer's log pipeline
// as it happens, so the tamper-evident record isn't trapped in the console.
// Fire-and-forget and fully best-effort: a slow or failing sink NEVER blocks or
// fails the gate. Sinks (any combination) come from per-org config
// (orgs.settings.siem) first, then env vars (single-tenant fallback):
//   • webhook  — POST the event as JSON to any URL (+ optional headers)
//   • datadog  — Datadog Logs intake  (settings.siem.datadog.api_key [, site])
//   • splunk   — Splunk HEC endpoint  (settings.siem.splunk.url + .token)
//
// Env fallback: SIEM_WEBHOOK_URL · DATADOG_API_KEY [+ DATADOG_SITE] ·
//               SPLUNK_HEC_URL + SPLUNK_HEC_TOKEN

function envCfg() {
  const c = {};
  if (process.env.SIEM_WEBHOOK_URL) c.webhook = process.env.SIEM_WEBHOOK_URL;
  if (process.env.DATADOG_API_KEY) c.datadog = { api_key: process.env.DATADOG_API_KEY, site: process.env.DATADOG_SITE };
  if (process.env.SPLUNK_HEC_URL && process.env.SPLUNK_HEC_TOKEN) c.splunk = { url: process.env.SPLUNK_HEC_URL, token: process.env.SPLUNK_HEC_TOKEN };
  return Object.keys(c).length ? c : null;
}

// Pure: turn a config + event into the list of { url, headers, body } posts to make.
// Exported so it can be unit-tested without touching the network.
export function buildPosts(cfg, event) {
  const posts = [];
  if (!cfg) return posts;
  if (cfg.webhook) posts.push({ url: cfg.webhook, headers: cfg.webhook_headers || {}, body: event });
  if (cfg.datadog?.api_key) {
    const site = cfg.datadog.site || "datadoghq.com";
    posts.push({
      url: `https://http-intake.logs.${site}/api/v2/logs`,
      headers: { "DD-API-KEY": cfg.datadog.api_key },
      body: [{ ddsource: "ephor", service: "ephor-gate", ddtags: `org:${event.org_id ?? "?"},kind:${event.kind ?? "?"}`, message: JSON.stringify(event), ...event }],
    });
  }
  if (cfg.splunk?.url && cfg.splunk?.token) {
    posts.push({ url: cfg.splunk.url, headers: { Authorization: `Splunk ${cfg.splunk.token}` }, body: { sourcetype: "ephor:audit", event } });
  }
  return posts;
}

export function createSiem({ log = () => {} } = {}) {
  const send = async ({ url, headers, body }) => {
    try {
      const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body) });
      if (!r.ok) log(`siem sink ${url.slice(0, 40)}… returned ${r.status}`);
    } catch (e) { log(`siem post failed (${url.slice(0, 40)}…): ${e.message}`); }
  };
  return {
    // Forward one event. orgSettings = the org's `settings` jsonb (may hold .siem).
    // Returns how many sinks it fanned out to (0 = none configured). Never throws.
    forward(orgSettings, event) {
      try {
        const cfg = orgSettings?.siem || envCfg();
        const posts = buildPosts(cfg, event);
        for (const p of posts) send(p); // fire and forget — do not await
        return posts.length;
      } catch (e) { log("siem forward skipped:", e.message); return 0; }
    },
  };
}
