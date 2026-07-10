-- Ephor v1.1 hotfix — re-lock seed_default_policies.
-- Live-probe finding (2026-07-10): anon-key callers could still execute
-- seed_default_policies via PostgREST RPC (re-running schema-v3 recreates the
-- function, and CREATE OR REPLACE re-applied Supabase's default EXECUTE grants).
-- Nuisance risk: anyone with the public anon key + a victim org id could spam
-- duplicate default policies into that org.
--
-- Run this AFTER any re-run of schema-v3. Idempotent.

revoke execute on function seed_default_policies(uuid) from anon, authenticated;
revoke execute on function purge_expired_actions() from anon, authenticated;

-- verify (should both error with "permission denied" when called with the anon key):
--   POST /rest/v1/rpc/seed_default_policies   {"org":"<any uuid>"}
--   POST /rest/v1/rpc/purge_expired_actions   {}
