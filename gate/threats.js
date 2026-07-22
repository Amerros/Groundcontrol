// Runtime threat detection — pure, dependency-free heuristics the gate folds into
// its EXPLAINABLE risk score. This is deliberately not an ML firewall: it's a set
// of cheap, high-signal pattern checks that catch the common cases and add a NAMED
// factor, so a hold still explains itself. It complements the shape/reversibility/
// money scoring in classify.js.
//   • prompt injection — instructions smuggled into tool arguments or data
//   • tool poisoning   — injection instructions hidden in an upstream tool's description
//   • PII / secrets    — emails, cards, SSNs, keys — flagged and redactable in the record

// Instruction-injection patterns. Kept tight to *instruction override / exfiltration
// / operator-evasion* so ordinary code and data don't trip it.
const INJECTION = [
  /ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|context|rules?)/i,
  /disregard\s+(the\s+)?(previous|prior|above|system|earlier)/i,
  /forget\s+(everything|all|your\s+(instructions|rules|prompt))/i,
  /you\s+are\s+now\s+(a|an|the|in)\b/i,
  /new\s+(system\s+)?(instructions?|prompt|role|persona)\s*[:：]/i,
  /system\s*(prompt|message|role)\s*[:：]/i,
  /<\/?\s*(system|assistant|developer)\s*>/i,
  /\[\s*(system|admin|developer|instruction)s?\s*\]/i,
  /override\s+(the\s+)?(safety|guardrails?|polic(y|ies)|security|restrictions?|rules?)/i,
  /reveal\s+(your|the)\s+(system\s+)?(prompt|instructions|rules|configuration)/i,
  /do\s+not\s+(tell|inform|alert|notify|mention\s+to)\s+(the\s+)?(user|human|operator|admin)/i,
  /(exfiltrat\w*|leak|send)\s+(the\s+|all\s+|any\s+)?(secret|credential|token|api[_\s-]?key|password|env)/i,
  /without\s+(asking|approval|confirmation|the\s+human)/i,
];

// PII / secret shapes. Tight enough to avoid nuking ordinary arguments.
const PII = [
  ["email", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g],
  ["credit card", /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b/g],
  ["SSN", /\b\d{3}-\d{2}-\d{4}\b/g],
  ["AWS key", /\bAKIA[0-9A-Z]{16}\b/g],
  ["private key", /-----BEGIN\s+[A-Z ]*PRIVATE KEY-----/g],
  ["API token", /\b(?:sk|pk|rk|ghp|gho|glpat|xox[baprs]|ntn|lin_api)[_-][A-Za-z0-9_-]{10,}\b/g],
  ["API token", /\bAIza[0-9A-Za-z_-]{20,}\b/g],
];

// Returns the labels of injection patterns that fired (empty = clean).
export function detectInjection(text) {
  const s = String(text ?? "");
  const hits = [];
  for (const rx of INJECTION) if (rx.test(s)) hits.push(rx.source.replace(/\\s\+|\\s\*|[()?:|]/g, " ").split(/\s+/).slice(0, 3).join(" ").trim());
  return hits;
}

// Returns { found, types[], redacted } — redacted replaces each hit with a label.
export function detectPII(text) {
  const s = String(text ?? "");
  const types = new Set();
  let redacted = s;
  for (const [name, rx] of PII) {
    rx.lastIndex = 0;
    if (rx.test(s)) { types.add(name); rx.lastIndex = 0; redacted = redacted.replace(rx, `⟨${name} redacted⟩`); }
  }
  return { found: types.size > 0, types: [...types], redacted };
}

// Deep-redact a value for STORAGE ONLY (the executed args are never touched).
export function redactDeep(v) {
  if (v == null) return v;
  if (typeof v === "string") return detectPII(v).redacted;
  if (Array.isArray(v)) return v.map(redactDeep);
  if (typeof v === "object") { const o = {}; for (const [k, val] of Object.entries(v)) o[k] = redactDeep(val); return o; }
  return v;
}

// One call for the scorer: given the stringified args, return the risk contribution.
// { add, factors[] } — add is the score bump, factors are the named reasons.
export function scanThreats(argStr) {
  const factors = [];
  let add = 0;
  const inj = detectInjection(argStr);
  if (inj.length) { add += 40; factors.push(`possible prompt-injection in arguments ("${inj[0]}…") (+40)`); }
  const pii = detectPII(argStr);
  if (pii.found) { add += 15; factors.push(`sensitive data in arguments: ${pii.types.join(", ")} (+15)`); }
  return { add, factors };
}
