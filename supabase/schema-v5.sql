-- GroundControl v0.6 — "ADD TO SLACK".
-- Run AFTER schema-v4.sql. Idempotent.
--
-- Each org connects its own Slack channel with one click (OAuth via
-- api/slack-oauth.js) — the webhook lives on the org row, so one hosted
-- gateway serving ten companies pings ten different channels.

alter table orgs add column if not exists slack_webhook_url text;
alter table orgs add column if not exists slack_channel text;

-- Column-level lockdown on orgs. Without this, the org_update RLS policy lets
-- any member UPDATE any column — including giving themselves plan='business'
-- for free. Console users may rename the org and manage its Slack connection;
-- plan/stripe columns are written only by the service_role (Stripe webhook).
revoke update on table orgs from authenticated, anon;
grant update (name, slack_webhook_url, slack_channel) on table orgs to authenticated;

-- Function lockdown. Supabase's default privileges grant EXECUTE on every new
-- function to anon/authenticated/service_role — so v4's "revoke from public"
-- on purge_expired_actions didn't actually stop anon-key callers from invoking
-- it over PostgREST RPC. Revoke the explicit grants; only the gateway/cron
-- (service_role) may purge, and only create_org may seed policies.
revoke execute on function purge_expired_actions() from anon, authenticated;
revoke execute on function seed_default_policies(uuid) from anon, authenticated;
