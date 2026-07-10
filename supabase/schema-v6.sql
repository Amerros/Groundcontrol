-- GroundControl v0.9 — TEAMS & PERSONALIZATION.
-- Run AFTER schema-v5.sql. Idempotent.
--
--   • Invite teammates by email — seats enforced per plan IN THE DATABASE:
--       trial 3 · starter 2 · team 10 · business/enterprise unlimited
--   • Per-org gate settings (orgs.settings jsonb) the gateway honors live:
--       hold_timeout_s, risk_medium, risk_high, maintenance_window, default_trust

-- ============================================================
-- 1. MEMBERSHIP ROSTER
-- ============================================================
alter table memberships add column if not exists email text;
alter table memberships add column if not exists invited_by uuid;

-- backfill emails for existing members from auth
update memberships m set email = u.email
  from auth.users u where u.id = m.user_id and m.email is null;

-- members see their whole org's roster (was: only their own row)
drop policy if exists mem_read on memberships;
create policy mem_read on memberships for select using (is_member(org_id));

-- ============================================================
-- 2. SEATS PER PLAN — same wall for console and api/invite.js
-- ============================================================
create or replace function plan_seats(p text) returns int language sql immutable as $$
  select case p when 'starter' then 2 when 'trial' then 3 when 'team' then 10 else null end;
$$;

create or replace function enforce_seat_limit()
returns trigger language plpgsql security definer set search_path = public as $$
declare lim int; cur int; org_plan text;
begin
  if exists (select 1 from memberships x where x.org_id = new.org_id and x.user_id = new.user_id) then return new; end if;
  select plan into org_plan from orgs where id = new.org_id;
  lim := plan_seats(coalesce(org_plan,'trial'));
  if lim is not null then
    select count(*) into cur from memberships x where x.org_id = new.org_id;
    if cur >= lim then
      raise exception 'Seat limit reached: the % plan includes % seats. Upgrade in the console to invite more teammates.', coalesce(org_plan,'trial'), lim;
    end if;
  end if;
  return new;
end; $$;

drop trigger if exists memberships_seat_limit on memberships;
create trigger memberships_seat_limit before insert on memberships
  for each row execute function enforce_seat_limit();

-- create_org stamps the owner's email on their membership row
create or replace function create_org(org_name text)
returns uuid language plpgsql security definer set search_path = public as $$
declare new_org uuid;
begin
  if auth.uid() is null then raise exception 'must be logged in'; end if;
  insert into orgs (name) values (coalesce(nullif(trim(org_name),''),'My Company')) returning id into new_org;
  insert into memberships (org_id, user_id, role, email)
    values (new_org, auth.uid(), 'owner', (select email from auth.users where id = auth.uid()));
  insert into controls (org_id, frozen) values (new_org, false);
  perform seed_default_policies(new_org);
  return new_org;
end; $$;

-- ============================================================
-- 3. PER-ORG GATE SETTINGS — the technical knobs, personalized
-- ============================================================
alter table orgs add column if not exists settings jsonb not null default '{}'::jsonb;

-- console users may edit name, slack connection, and settings — never plan/stripe
revoke update on table orgs from authenticated, anon;
grant update (name, slack_webhook_url, slack_channel, settings) on table orgs to authenticated;
