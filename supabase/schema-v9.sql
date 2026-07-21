-- Ephor v1.3 — NEW PRICING + APPROVALS-BECOME-POLICY.
-- Run AFTER schema.sql … schema-v8.sql. Idempotent.
--
-- Repricing (matches the pricing page): the gate is free to run; what you pay
-- for is the tamper-evident record and how long you keep it. Retention is the
-- ladder, seats are the unit.
--   developer   2 agents  ·   7-day retention   ($0 / forever)
--   team       10 agents  ·  90-day retention   ($49 / seat · mo)
--   business   unlimited  ·   1-year retention   ($99 / seat · mo) + compliance exports
--   enterprise unlimited  ·  ~10-year retention  (custom) + attestations
--   trial      10 agents  ·  90-day retention   (generous during the pilot)
--   starter     3 agents  ·  30-day retention   (LEGACY — kept so old orgs don't break)

-- ============================================================
-- 1. PLAN LIMITS — add the free `developer` tier, keep legacy plans working.
--    Unknown/unset plans fail SMALL (free-tier limits) rather than unlimited.
-- ============================================================
create or replace function plan_limits(p text, out max_agents int, out retention_days int)
language sql immutable as $$
  select case p
           when 'developer'  then 2
           when 'starter'    then 3       -- legacy
           when 'trial'      then 10
           when 'team'       then 10
           when 'business'   then null    -- unlimited
           when 'enterprise' then null    -- unlimited
           else 2                          -- fail small
         end,
         case p
           when 'developer'  then 7
           when 'starter'    then 30      -- legacy
           when 'trial'      then 90
           when 'team'       then 90
           when 'business'   then 365
           when 'enterprise' then 3650
           else 7
         end;
$$;

-- ============================================================
-- 2. APPROVAL STREAKS — the counter behind "approvals-become-policy".
--    The gateway (service_role) increments per (org, agent, server, tool);
--    when the count crosses the org's threshold it learns a narrow allow rule.
--    Console users may READ their own streaks (to show "learned N/5"); only the
--    trusted gateway writes them.
-- ============================================================
create table if not exists approval_streaks (
  org_id     uuid    not null references orgs(id) on delete cascade,
  agent_id   text    not null,
  server     text    not null,
  tool       text    not null,
  count      int     not null default 0,
  updated_at timestamptz not null default now(),
  primary key (org_id, agent_id, server, tool)
);

alter table approval_streaks enable row level security;
drop policy if exists streaks_read on approval_streaks;
create policy streaks_read on approval_streaks for select using (is_member(org_id));
-- no insert/update/delete policy → writes are service_role-only (the gateway).

grant select on table approval_streaks to authenticated;

-- ============================================================
-- 3. (optional) Default new signups to the free `developer` plan rather than a
--    time-boxed trial. Comment out if you prefer the 14-day trial default.
-- ============================================================
-- alter table orgs alter column plan set default 'developer';
