-- GroundControl v0.5 — BILLING & PLAN ENFORCEMENT.
-- Run AFTER schema.sql, schema-v2.sql, schema-v3.sql. Idempotent where practical.
--
-- The pricing page's numbers become real here, enforced in the DATABASE so both
-- the console (anon key + RLS) and the gateway (service_role) hit the same wall:
--   trial     10 agents · 30-day action retention   (the free 14-day pilot)
--   starter    3 agents · 30-day retention
--   team      10 agents · 90-day retention          (+ Slack/Teams approvals, gate-side)
--   business  unlimited · 1-year retention
--   enterprise unlimited · 10-year retention
-- Stripe writes orgs.plan via api/stripe-webhook.js; nothing else needs to know
-- about Stripe.

-- ============================================================
-- 1. SUBSCRIPTION STATE ON orgs
-- ============================================================
alter table orgs add column if not exists stripe_subscription_id text;
alter table orgs add column if not exists plan_status text not null default 'trialing';
alter table orgs add column if not exists trial_ends_at timestamptz not null default now() + interval '14 days';

-- ============================================================
-- 2. PLAN LIMITS (single source of truth)
-- ============================================================
create or replace function plan_limits(p text, out max_agents int, out retention_days int)
language sql immutable as $$
  select case p when 'starter' then 3 when 'trial' then 10 when 'team' then 10 else null end,
         case p when 'team' then 90 when 'business' then 365 when 'enterprise' then 3650 else 30 end;
$$;

-- ============================================================
-- 3. AGENT LIMIT — before-insert trigger, so the console (RLS) and the
--    gateway (service_role) are both stopped at the same wall.
-- ============================================================
create or replace function enforce_agent_limit()
returns trigger language plpgsql security definer set search_path = public as $$
declare lim int; cur int; org_plan text;
begin
  -- upserts fire BEFORE INSERT even when they resolve to an update — an
  -- existing agent re-registering must never trip the limit
  if exists (select 1 from agents a where a.id = new.id) then return new; end if;
  if new.org_id is null then return new; end if;   -- unprovisioned rows are refused by the gate itself
  select plan into org_plan from orgs where id = new.org_id;
  select max_agents into lim from plan_limits(coalesce(org_plan, 'trial'));
  if lim is not null then
    select count(*) into cur from agents a where a.org_id = new.org_id;
    if cur >= lim then
      raise exception 'Agent limit reached: the % plan includes % agents. Upgrade in the console to add more.', coalesce(org_plan,'trial'), lim;
    end if;
  end if;
  return new;
end; $$;

drop trigger if exists agents_plan_limit on agents;
create trigger agents_plan_limit before insert on agents
  for each row execute function enforce_agent_limit();

-- ============================================================
-- 4. RETENTION — purge each org's actions past its plan window.
--    Called daily by api/purge.js (Vercel Cron) or pg_cron below.
--    The audit chain (audit_events) is NEVER pruned: removing links would
--    break hash-chain verification, and it is the compliance artifact.
-- ============================================================
create or replace function purge_expired_actions()
returns table(org_id uuid, purged bigint)
language plpgsql security definer set search_path = public as $$
declare o record; n bigint;
begin
  for o in select id, plan from orgs loop
    delete from actions a
      where a.org_id = o.id
        and a.verdict <> 'hold'   -- never yank an action out from under a waiting gate
        and a.ts < now() - make_interval(days => (select retention_days from plan_limits(coalesce(o.plan,'trial'))));
    get diagnostics n = row_count;
    if n > 0 then org_id := o.id; purged := n; return next; end if;
  end loop;
end; $$;

revoke all on function purge_expired_actions() from public;
-- service_role only (the cron endpoint) — console users can't trigger purges.

-- Optional: run it inside Postgres daily if the pg_cron extension is available
-- (Supabase: Database → Extensions → pg_cron). Harmless no-op otherwise.
do $$
begin
  perform cron.schedule('gc-retention-purge', '0 4 * * *', 'select purge_expired_actions()');
  raise notice 'pg_cron scheduled: gc-retention-purge daily at 04:00 UTC';
exception when others then
  raise notice 'pg_cron not available — rely on the Vercel cron hitting /api/purge instead';
end $$;
