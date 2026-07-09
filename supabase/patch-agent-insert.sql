-- Run this once so the Tower's "Connect agent" wizard can register new agents.
drop policy if exists "demo insert agents" on agents;
create policy "demo insert agents" on agents for insert with check (true);
