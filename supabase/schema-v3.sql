-- GroundControl v0.4 — MULTI-TENANCY & AUTH.
-- Turns the single shared demo into a real SaaS: every company (org) is isolated
-- by row-level security. A logged-in user only ever sees their org's data.
-- Run AFTER schema.sql and schema-v2.sql. Idempotent where practical.
--
-- Security model:
--   • Console (browser) uses the ANON key + a logged-in user's JWT. RLS scopes
--     every table to the orgs the user belongs to (via `memberships`).
--   • Gateway uses the SERVICE_ROLE key (trusted infra) — it bypasses RLS but
--     stamps the correct org_id on every write, taken from the agent's org.
--   • auth.uid() is NULL for anonymous callers, so the default is "see nothing".

-- ============================================================
-- 1. TENANCY TABLES
-- ============================================================
create table if not exists orgs (
  id          uuid primary key default gen_random_uuid(),
  name        text not null,
  plan        text not null default 'trial' check (plan in ('trial','starter','team','business','enterprise')),
  stripe_customer_id text,
  created_at  timestamptz not null default now()
);

create table if not exists memberships (
  org_id      uuid not null references orgs(id) on delete cascade,
  user_id     uuid not null references auth.users(id) on delete cascade,
  role        text not null default 'owner' check (role in ('owner','admin','operator','viewer')),
  created_at  timestamptz not null default now(),
  primary key (org_id, user_id)
);
create index if not exists memberships_user_idx on memberships(user_id);

-- ============================================================
-- 2. ADD org_id TO EVERY DATA TABLE
-- ============================================================
alter table agents        add column if not exists org_id uuid references orgs(id) on delete cascade;
alter table actions       add column if not exists org_id uuid references orgs(id) on delete cascade;
alter table policies      add column if not exists org_id uuid references orgs(id) on delete cascade;
alter table audit_events  add column if not exists org_id uuid references orgs(id) on delete cascade;

create index if not exists agents_org_idx  on agents(org_id);
create index if not exists actions_org_idx on actions(org_id);
create index if not exists policies_org_idx on policies(org_id);
create index if not exists audit_org_idx   on audit_events(org_id);

-- controls becomes per-org (was a single global row locked to id=1).
-- The old table had `id int primary key check(id=1)` which allows only ONE row —
-- drop that so each org can have its own control row.
alter table controls add column if not exists org_id uuid references orgs(id) on delete cascade;
alter table controls drop column if exists id cascade;   -- removes the id PK + check(id=1)
-- controls is in the realtime publication; dropping its PK removed its replica
-- identity, so it can't publish deletes. Give it a full replica identity first.
alter table controls replica identity full;
delete from controls where org_id is null;               -- drop the old global row
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'controls_pkey') then
    alter table controls add primary key (org_id);
  end if;
end $$;

-- ============================================================
-- 3. HELPERS
-- ============================================================
-- membership test used by every policy
create or replace function is_member(target uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from memberships m where m.org_id = target and m.user_id = auth.uid());
$$;

-- seed the default rulebook for a new org
create or replace function seed_default_policies(org uuid)
returns void language sql security definer set search_path = public as $$
  insert into policies (ord, name, description, agents, verbs, ns_mode, effect, enabled, locked, servers, tools, risks, org_id) values
   (1,'Secrets need clearance','secret reads always go to the queue',null,array['read-secret'],null,'hold',true,false,null,null,null,org),
   (2,'Reads auto-clear','get / list / describe / logs / top / explain',null,array['get','list','describe','logs','top','explain','api-resources','version','config'],null,'allow',true,false,null,null,null,org),
   (3,'Destructive ops need clearance','delete / exec / cordon / drain / edit',null,array['delete','exec','cordon','drain','edit','taint'],null,'hold',true,false,null,null,null,org),
   (5,'Low-risk tools auto-clear','reads/searches on any connected system',null,null,null,'allow',true,false,null,null,array['low'],org),
   (6,'High-risk tools need clearance','destructive/sensitive tools on any connected system',null,null,null,'hold',true,false,null,null,array['high'],org),
   (7,'Default — writes need clearance','anything not matched above goes to the queue',null,null,null,'hold',true,true,null,null,null,org);
$$;

-- create an org + make the caller its owner + seed policies & controls.
-- SECURITY DEFINER so it can write the membership, but it can ONLY ever add
-- the authenticated caller (auth.uid()) — never someone else.
create or replace function create_org(org_name text)
returns uuid language plpgsql security definer set search_path = public as $$
declare new_org uuid;
begin
  if auth.uid() is null then raise exception 'must be logged in'; end if;
  insert into orgs (name) values (coalesce(nullif(trim(org_name),''),'My Company')) returning id into new_org;
  insert into memberships (org_id, user_id, role) values (new_org, auth.uid(), 'owner');
  insert into controls (org_id, frozen) values (new_org, false);
  perform seed_default_policies(new_org);
  return new_org;
end; $$;

revoke all on function create_org(text) from public;
grant execute on function create_org(text) to authenticated;

-- ============================================================
-- 4. BACKFILL EXISTING DEMO DATA INTO A "Demo" ORG
--    (keeps the gateway working during transition; invisible in the console
--     until you add yourself to it)
-- ============================================================
do $$
declare demo uuid;
begin
  select id into demo from orgs where name = 'Demo (legacy)' limit 1;
  if demo is null then
    insert into orgs (name, plan) values ('Demo (legacy)','trial') returning id into demo;
    insert into controls (org_id, frozen) values (demo, false) on conflict (org_id) do nothing;
  end if;
  update agents       set org_id = demo where org_id is null;
  update actions      set org_id = demo where org_id is null;
  update policies     set org_id = demo where org_id is null;
  update audit_events set org_id = demo where org_id is null;
end $$;

-- ============================================================
-- 5. LOCK DOWN RLS — replace the demo-era using(true) with tenant scoping
-- ============================================================
alter table orgs         enable row level security;
alter table memberships  enable row level security;
alter table agents       enable row level security;
alter table actions      enable row level security;
alter table policies     enable row level security;
alter table controls     enable row level security;
alter table audit_events enable row level security;

-- drop every permissive demo policy
do $$
declare r record;
begin
  for r in select schemaname, tablename, policyname from pg_policies
           where schemaname='public' and tablename in ('agents','actions','policies','controls','audit_events','orgs','memberships')
  loop execute format('drop policy if exists %I on %I.%I', r.policyname, r.schemaname, r.tablename); end loop;
end $$;

-- orgs: see/UPDATE orgs you belong to; create via create_org() only
create policy org_read   on orgs for select using (is_member(id));
create policy org_update on orgs for update using (is_member(id)) with check (is_member(id));

-- memberships: see your own membership rows
create policy mem_read on memberships for select using (user_id = auth.uid());

-- data tables: strictly scoped to the caller's orgs
create policy agents_rw   on agents       for all using (is_member(org_id)) with check (is_member(org_id));
create policy actions_read on actions      for select using (is_member(org_id));
create policy actions_upd  on actions      for update using (is_member(org_id)) with check (is_member(org_id));
create policy policies_rw  on policies      for all using (is_member(org_id)) with check (is_member(org_id));
create policy controls_read on controls     for select using (is_member(org_id));
create policy controls_upd  on controls     for update using (is_member(org_id)) with check (is_member(org_id));
create policy audit_read   on audit_events for select using (is_member(org_id));
-- NOTE: no INSERT/DELETE policy on audit_events for users — only the gateway
-- (service_role) appends, and nothing can edit. Tamper-evidence preserved.
-- NOTE: no INSERT policy on actions for users — the gateway creates them; users
-- only approve/deny (UPDATE). Agents can't be spoofed from the browser.
