-- Ephor v1.4 — REVERSE TRIAL: 7-day full-access pilot, then auto-drop to free.
-- Run AFTER schema-v9.sql. Idempotent.
--
-- Model (a "reverse trial" — the PLG default in 2026): a new company starts on
-- `trial` with full Team-level access for 7 days, then expire_trials() drops it
-- to the free `developer` plan (2 agents · 7-day retention). Data is kept and the
-- audit chain is never touched — only limits shrink. Upgrading to team/business
-- via Stripe opts out of the downgrade. Day 7 is where the decision lands.

-- ============================================================
-- 1. Allow the free `developer` plan through the CHECK constraint.
--    schema-v9 referenced `developer` in plan_limits but never widened this —
--    without it, ANY write of plan='developer' (expiry, or a Stripe cancel)
--    fails with a check violation, silently blocking the whole free tier.
-- ============================================================
alter table orgs drop constraint if exists orgs_plan_check;
alter table orgs add  constraint orgs_plan_check
  check (plan in ('developer','trial','starter','team','business','enterprise'));

-- ============================================================
-- 2. Shorten the pilot to 7 days. Affects NEW signups only — existing orgs keep
--    whatever trial_ends_at they were given.
-- ============================================================
alter table orgs alter column trial_ends_at set default now() + interval '7 days';

-- ============================================================
-- 3. expire_trials() — pilots past their window drop to the free developer plan.
--    Only untouched `trial` orgs are affected; subscribed (team/business/…) and
--    already-free (developer) orgs are ignored. Returns the orgs it expired so
--    the daily cron (api/purge.js) can email their owners.
-- ============================================================
create or replace function expire_trials()
returns table(org_id uuid)
language plpgsql security definer set search_path = public as $$
begin
  return query
    update orgs
       set plan = 'developer', plan_status = 'trial_expired'
     where plan = 'trial'
       and trial_ends_at is not null
       and trial_ends_at < now()
    returning id;
end; $$;

revoke all on function expire_trials() from public;  -- service_role (the cron) only
