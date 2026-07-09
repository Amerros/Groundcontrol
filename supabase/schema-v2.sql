-- GroundControl v0.2 migration — identity & policy layer upgrade.
-- Safe to run on top of schema.sql (idempotent). Paste into Supabase SQL Editor → Run.

-- ---------- agents: identity, revocation, autonomy budgets ----------
alter table agents drop constraint if exists agents_status_check;
alter table agents add constraint agents_status_check
  check (status in ('active','idle','suspended','revoked'));
alter table agents add column if not exists token text;             -- optional identity token the gateway must present
alter table agents add column if not exists budget_per_hour int;    -- autonomy budget: max actions/hour (null = unlimited)
alter table agents add column if not exists last_seen timestamptz;

-- ---------- actions: any tool from any connected system ----------
alter table actions add column if not exists server text;           -- upstream MCP server (github, filesystem, kubernetes…)
alter table actions add column if not exists tool text;             -- tool name on that server
alter table actions add column if not exists args jsonb;            -- full call arguments (replay)
alter table actions add column if not exists session_id text;       -- groups one agent session for replay
alter table actions add column if not exists risk_score int;        -- 0–100 explainable risk score
alter table actions add column if not exists risk_factors jsonb;    -- named factors behind the score

-- ---------- policies: generic matchers beyond kubectl verbs ----------
alter table policies add column if not exists servers text[];       -- null = any server
alter table policies add column if not exists tools text[];         -- null = any tool ('*' globs allowed)
alter table policies add column if not exists risks text[];         -- null = any risk

-- ---------- controls: the kill switch ----------
create table if not exists controls (
  id          int primary key default 1 check (id = 1),
  frozen      boolean not null default false,
  updated_at  timestamptz not null default now()
);
insert into controls (id) values (1) on conflict (id) do nothing;

-- ---------- audit_events: append-only, tamper-evident hash chain ----------
create table if not exists audit_events (
  seq        bigserial primary key,
  ts         timestamptz not null default now(),
  action_id  uuid,
  kind       text not null,        -- proposed | decided | executed | denied | error | control
  payload    jsonb not null,
  prev_hash  text not null,
  hash       text not null
);

-- realtime + RLS
alter publication supabase_realtime add table controls;
alter table controls enable row level security;
alter table audit_events enable row level security;
create policy "demo read controls"   on controls for select using (true);
create policy "demo flip controls"   on controls for update using (true) with check (true);
create policy "demo read audit"      on audit_events for select using (true);
-- note: no anon INSERT/UPDATE/DELETE policy on audit_events — only the gate
-- (service role) can append, and nothing can edit. That's the tamper-evidence posture.

-- ---------- allow the console (anon) to register agents via the Connect wizard ----------
drop policy if exists "demo insert agents" on agents;
create policy "demo insert agents" on agents for insert with check (true);

-- ---------- generic policy seed (kubectl rules from v1 keep working) ----------
update policies set ord = 7 where locked = true and name like 'Default%';
insert into policies (ord, name, description, agents, verbs, ns_mode, effect, enabled, locked, servers, tools, risks)
select 5, 'Low-risk tools auto-clear', 'reads/searches on any connected system', null, null, null, 'allow', true, false, null, null, array['low']
where not exists (select 1 from policies where name = 'Low-risk tools auto-clear');
insert into policies (ord, name, description, agents, verbs, ns_mode, effect, enabled, locked, servers, tools, risks)
select 6, 'High-risk tools need clearance', 'destructive/sensitive tools on any connected system', null, null, null, 'hold', true, false, null, null, array['high']
where not exists (select 1 from policies where name = 'High-risk tools need clearance');
