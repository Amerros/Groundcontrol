#!/usr/bin/env node
// SECURITY PROOF: tenant isolation. Creates two companies (orgs) with two users,
// puts an agent + action in each, then tries to read across the boundary as each
// user. Company A must NOT be able to see Company B's data — and vice versa.
//
// Uses the ANON key for the user-facing clients (exactly what the browser uses),
// and the SERVICE key only to create confirmed test users and to clean up.
import "dotenv/config";
import { createClient } from "@supabase/supabase-js";

const URL = process.env.SUPABASE_URL, SVC = process.env.SUPABASE_SERVICE_KEY, ANON = process.env.SUPABASE_ANON_KEY;
if (!URL || !SVC || !ANON) { console.error("set SUPABASE_URL, SUPABASE_SERVICE_KEY, SUPABASE_ANON_KEY"); process.exit(1); }
const admin = createClient(URL, SVC, { auth: { persistSession: false } });
const pass = "Test-" + Math.random().toString(36).slice(2, 10) + "!A9";
let fails = 0;
const ok = (c, m) => { console.log((c ? "\x1b[32mPASS\x1b[0m " : "\x1b[31mFAIL\x1b[0m ") + m); if (!c) fails++; };

async function mkUser(email) {
  const { data, error } = await admin.auth.admin.createUser({ email, password: pass, email_confirm: true });
  if (error) throw new Error(error.message);
  return data.user.id;
}
async function userClient(email) {
  const c = createClient(URL, ANON, { auth: { persistSession: false } });
  const { error } = await c.auth.signInWithPassword({ email, password: pass });
  if (error) throw new Error("signin: " + error.message);
  return c;
}

const A = `gc-test-a-${Date.now()}@example.com`, B = `gc-test-b-${Date.now()}@example.com`;
let uaId, ubId, orgA, orgB;
try {
  uaId = await mkUser(A); ubId = await mkUser(B);
  const ca = await userClient(A), cb = await userClient(B);

  // each user creates their own company
  ({ data: orgA } = await ca.rpc("create_org", { org_name: "Company A" }));
  ({ data: orgB } = await cb.rpc("create_org", { org_name: "Company B" }));
  ok(!!orgA && !!orgB && orgA !== orgB, `two distinct orgs created (A=${String(orgA).slice(0, 8)} B=${String(orgB).slice(0, 8)})`);

  // each puts an agent in their org
  await ca.from("agents").insert({ id: "agent-a-" + Date.now(), name: "a", org_id: orgA, trust: "guarded" });
  await cb.from("agents").insert({ id: "agent-b-" + Date.now(), name: "b", org_id: orgB, trust: "guarded" });

  // THE PROOF: cross-tenant reads must return nothing
  const aSeesOwnAgents = (await ca.from("agents").select("id,org_id")).data || [];
  const aSeesBsAgents  = (await ca.from("agents").select("id").eq("org_id", orgB)).data || [];
  const aSeesOwnPolicies = (await ca.from("policies").select("id")).data || [];
  const aSeesBsControls = (await ca.from("controls").select("org_id").eq("org_id", orgB)).data || [];
  const aSeesOrgB = (await ca.from("orgs").select("id").eq("id", orgB)).data || [];

  ok(aSeesOwnAgents.length >= 1 && aSeesOwnAgents.every(x => x.org_id === orgA), `A sees only its OWN agents (${aSeesOwnAgents.length})`);
  ok(aSeesBsAgents.length === 0, "A canNOT see Company B's agents");
  ok(aSeesOwnPolicies.length === 6, `A sees its own 6 seeded policies (got ${aSeesOwnPolicies.length})`);
  ok(aSeesBsControls.length === 0, "A canNOT see Company B's kill-switch/controls");
  ok(aSeesOrgB.length === 0, "A canNOT see Company B's org record");

  // symmetric check
  const bSeesAsAgents = (await cb.from("agents").select("id").eq("org_id", orgA)).data || [];
  ok(bSeesAsAgents.length === 0, "B canNOT see Company A's agents (symmetric)");

  // write-across must fail too (insert an agent into the OTHER org)
  const crossWrite = await ca.from("agents").insert({ id: "evil-" + Date.now(), name: "x", org_id: orgB, trust: "autonomous" });
  ok(!!crossWrite.error, "A canNOT write an agent into Company B (RLS blocks the insert)");

  // anonymous (no login) sees nothing
  const anon = createClient(URL, ANON, { auth: { persistSession: false } });
  const anonAgents = (await anon.from("agents").select("id")).data || [];
  ok(anonAgents.length === 0, "anonymous (not logged in) sees NO agents at all");

} catch (e) {
  console.error("test error:", e.message); fails++;
} finally {
  // cleanup: delete test orgs (cascades agents/policies/controls) and users
  if (orgA) await admin.from("orgs").delete().eq("id", orgA);
  if (orgB) await admin.from("orgs").delete().eq("id", orgB);
  if (uaId) await admin.auth.admin.deleteUser(uaId);
  if (ubId) await admin.auth.admin.deleteUser(ubId);
  console.log("\n" + (fails === 0 ? "\x1b[32m✓ TENANT ISOLATION HOLDS — all checks passed\x1b[0m" : `\x1b[31m✗ ${fails} isolation check(s) FAILED\x1b[0m`));
  process.exit(fails === 0 ? 0 : 1);
}
