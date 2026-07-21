// Proof that risk scoring is blast-radius aware, not just tool-name-shaped.
// Run: node gate/test-classify.js   (exits non-zero if any assertion fails)
import { scoreTool, scoreKubectl } from "./classify.js";
import { READS } from "./policy.js";

let fails = 0;
const show = (label, r) => console.log(`  ${label.padEnd(46)} score=${String(r.score).padStart(3)} ${r.level.toUpperCase().padEnd(6)} :: ${r.factors.join(" · ")}`);
function assert(name, cond, r) { const ok = !!cond; if (!ok) fails++; console.log(`${ok ? "PASS" : "FAIL"}  ${name}`); if (r) show("", r); }

console.log("\n— money-at-risk: same 'update' shape, different blast radius —");
const budgetSmall = scoreTool("ads", "update_budget", { campaign: "c1", amount: 200 });
const budgetBig   = scoreTool("ads", "update_budget", { campaign: "c1", amount: 2000 });
const budgetHuge  = scoreTool("ads", "update_budget", { campaign: "c1", amount: 25000 });
show("update_budget $200", budgetSmall);
show("update_budget $2,000", budgetBig);
show("update_budget $25,000", budgetHuge);
assert("bigger money ⇒ strictly higher score", budgetBig.score > budgetSmall.score && budgetHuge.score > budgetBig.score);
assert("$25k budget change lands in a hold bucket (medium+)", budgetHuge.level !== "low");

console.log("\n— Stripe amounts are in cents —");
const refund = scoreTool("stripe", "create_refund", { charge: "ch_1", amount: 500000 }); // $5,000
show("stripe create_refund 500000¢", refund);
assert("cents converted ⇒ high", refund.level === "high", refund);

console.log("\n— reversibility axis: delete ≠ edit —");
const del = scoreTool("mongodb", "delete", {});
const edit = scoreTool("mongodb", "update", { where: { id: 1 } });
show("mongodb delete (no filter)", del);
show("mongodb update (scoped)", edit);
assert("irreversible delete scores higher than scoped update", del.score > edit.score);
assert("unscoped delete flags blast radius", del.factors.some((f) => /scope filter/.test(f)), del);

console.log("\n— reads still auto-clear —");
const read = scoreTool("github", "list_issues", { repo: "x" });
show("github list_issues", read);
assert("read is low", read.level === "low");

console.log("\n— secrets always high —");
const sec = scoreTool("aws", "get_secret_value", { id: "prod/db" });
show("aws get_secret_value", sec);
assert("secret read is high", sec.level === "high");

console.log("\n— kubectl blast radius: delete --all —");
const k1 = scoreKubectl("delete", "payments", READS, ["delete", "pods", "--all", "-n", "payments"]);
const k2 = scoreKubectl("delete", "sandbox", READS, ["delete", "pod", "web-1", "-n", "sandbox"]);
show("kubectl delete pods --all -n payments", k1);
show("kubectl delete pod web-1 -n sandbox", k2);
assert("--all in prod ns beats a single scoped delete", k1.score > k2.score);

console.log(`\n${fails ? "❌ " + fails + " assertion(s) failed" : "✅ all assertions passed"}\n`);
process.exit(fails ? 1 : 0);
