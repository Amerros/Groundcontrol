-- Ephor v1.2 — GATEWAY KEYS: self-serve self-hosting without the service key.
-- Run AFTER schema-v7.sql. Idempotent.
--
-- Customers running the gate on their own machines authenticate with an
-- ORG-SCOPED gateway key (a JWT minted by api/gateway-key.js, role
-- 'authenticated', claim gw_org=<their org>). RLS below lets that key do
-- exactly what a gateway needs — inside its own org, nothing else:
--   read org/policies/controls · manage agents · record actions · append to
--   the audit chain (insert-only: tamper-evidence preserved).
-- The service_role key remains for Ephor-operated infra only and NEVER
-- leaves Ephor. Normal user sessions have no gw_org claim → every policy
-- below evaluates to false for them.

create or replace function gw_org() returns uuid language sql stable as $$
  select nullif(current_setting('request.jwt.claims', true)::json->>'gw_org','')::uuid
$$;

drop policy if exists gw_orgs_read     on orgs;
drop policy if exists gw_agents_read   on agents;
drop policy if exists gw_agents_ins    on agents;
drop policy if exists gw_agents_upd    on agents;
drop policy if exists gw_policies_read on policies;
drop policy if exists gw_controls_read on controls;
drop policy if exists gw_actions_read  on actions;
drop policy if exists gw_actions_ins   on actions;
drop policy if exists gw_actions_upd   on actions;
drop policy if exists gw_audit_read    on audit_events;
drop policy if exists gw_audit_ins     on audit_events;

create policy gw_orgs_read     on orgs         for select using (id = gw_org());
create policy gw_agents_read   on agents       for select using (org_id = gw_org());
create policy gw_agents_ins    on agents       for insert with check (org_id = gw_org());
create policy gw_agents_upd    on agents       for update using (org_id = gw_org()) with check (org_id = gw_org());
create policy gw_policies_read on policies     for select using (org_id = gw_org());
create policy gw_controls_read on controls     for select using (org_id = gw_org());
create policy gw_actions_read  on actions      for select using (org_id = gw_org());
create policy gw_actions_ins   on actions      for insert with check (org_id = gw_org());
create policy gw_actions_upd   on actions      for update using (org_id = gw_org()) with check (org_id = gw_org());
create policy gw_audit_read    on audit_events for select using (org_id = gw_org());
create policy gw_audit_ins     on audit_events for insert with check (org_id = gw_org());
-- NOTE: no UPDATE/DELETE on audit_events for anyone — the chain stays append-only.
