-- GroundControl v0.1 schema
-- Run this once in the Supabase SQL editor (Dashboard → SQL Editor → New query → paste → Run).

create table if not exists agents (
  id          text primary key,
  name        text not null,
  kind        text not null default 'MCP agent',
  conn        text not null default 'MCP proxy',
  ns          text not null default 'default',
  trust       text not null default 'guarded' check (trust in ('read-only','guarded','autonomous')),
  status      text not null default 'active' check (status in ('active','idle','suspended')),
  created_at  timestamptz not null default now()
);

create table if not exists policies (
  id          uuid primary key default gen_random_uuid(),
  ord         int  not null,
  name        text not null,
  description text not null default '',
  agents      text[],              -- null = any agent
  verbs       text[],              -- null = any verb
  ns_mode     text,                -- 'own' = only agent's home namespace matches
  effect      text not null check (effect in ('allow','hold','deny')),
  enabled     boolean not null default true,
  locked      boolean not null default false
);

create table if not exists actions (
  id          uuid primary key default gen_random_uuid(),
  ts          timestamptz not null default now(),
  agent_id    text not null references agents(id),
  verb        text not null,
  cmd         text not null,
  ns          text,
  risk        text not null check (risk in ('low','medium','high')),
  reason      text,                -- the agent's stated reasoning
  verdict     text not null check (verdict in ('hold','cleared','approved','denied','expired','error')),
  actor       text,                -- 'policy' | 'human' | 'trust'
  policy_name text,
  trace       jsonb not null default '[]'::jsonb,
  output      text,               -- kubectl stdout/stderr (truncated)
  latency_ms  int,
  decided_at  timestamptz
);

create index if not exists actions_ts_idx on actions (ts desc);
create index if not exists actions_verdict_idx on actions (verdict);

-- Realtime: the Tower console subscribes to changes on these tables
alter publication supabase_realtime add table actions;
alter publication supabase_realtime add table agents;
alter publication supabase_realtime add table policies;

-- RLS: demo posture — anon key may read everything and write decisions/policies.
-- (Single-operator demo. Tighten with Supabase Auth before multi-user use.)
alter table agents   enable row level security;
alter table policies enable row level security;
alter table actions  enable row level security;

create policy "demo read agents"     on agents   for select using (true);
create policy "demo update agents"   on agents   for update using (true) with check (true);
create policy "demo read policies"   on policies for select using (true);
create policy "demo write policies"  on policies for all    using (true) with check (true);
create policy "demo read actions"    on actions  for select using (true);
create policy "demo decide actions"  on actions  for update using (true) with check (true);

-- Seed: the default rulebook (same semantics as the demo console)
insert into policies (ord, name, description, agents, verbs, ns_mode, effect, enabled, locked) values
 (1, 'Secrets need clearance',        'secret reads always go to the queue',                null, array['read-secret'], null, 'hold',  true, false),
 (2, 'Reads auto-clear',              'get / list / describe / logs / top / explain',       null, array['get','list','describe','logs','top','explain','api-resources','version','config'], null, 'allow', true, false),
 (3, 'Destructive ops need clearance','delete / exec / cordon / drain / edit',              null, array['delete','exec','cordon','drain','edit','taint'], null, 'hold', true, false),
 (4, 'Default — writes need clearance','anything not matched above goes to the queue',      null, null, null, 'hold', true, true);
