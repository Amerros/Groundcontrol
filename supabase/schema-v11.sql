-- Ephor v1.5 — RUNTIME THREATS, SIEM STREAMING, ABAC CONDITIONS, IDENTITY HARDENING.
-- Run AFTER schema-v10.sql. Idempotent.

-- ============================================================
-- 1. POLICY CONDITIONS (ABAC-lite). A policy that carries `conditions` only
--    matches when they ALSO pass — evaluated in gate/policy.js. Examples:
--      {"max_amount": 100}                      -- e.g. auto-allow refunds under $100
--      {"risk_at_most": 50}                     -- only auto-clear low/medium risk
--      {"arg_equals": {"namespace": "sandbox"}} -- only in the sandbox namespace
--      {"arg_matches": {"repo": "^sandbox/"}}    -- only repos under sandbox/
--      {"time_utc": [2, 5]}                      -- only during a maintenance window
-- ============================================================
alter table policies add column if not exists conditions jsonb;

-- ============================================================
-- 2. IDENTITY HARDENING on agents.
--    token_expires_at — the gate DENIES (and records) any call presented after
--                       this instant, so gateway keys can be short-lived/rotated.
--    verified         — unverified agents never auto-clear a non-low action; they
--                       fall through to a human hold regardless of trust level.
-- ============================================================
alter table agents add column if not exists token_expires_at timestamptz;
alter table agents add column if not exists verified boolean not null default true;

-- ============================================================
-- 3. SIEM STREAMING needs no new column — config lives in orgs.settings.siem
--    (jsonb, added in schema-v6). The gateway streams every audit event out to
--    any combination of sinks. Shape written by the console (or set directly):
--      settings.siem = {
--        "webhook": "https://logs.example.com/ingest",
--        "webhook_headers": {"X-Api-Key": "…"},
--        "datadog": {"api_key": "…", "site": "datadoghq.com"},
--        "splunk":  {"url": "https://http-inputs-xxx.splunkcloud.com/services/collector", "token": "…"}
--      }
--    Single-tenant fallback via env: SIEM_WEBHOOK_URL · DATADOG_API_KEY[/DATADOG_SITE]
--    · SPLUNK_HEC_URL + SPLUNK_HEC_TOKEN.
-- ============================================================
-- (no-op: documentation only)
