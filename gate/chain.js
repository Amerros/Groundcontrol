// Tamper-evident audit chain: every event hashes its predecessor.
// hash = sha256( prev_hash | kind | action_id | stableStringify(payload) )
// The same computation runs in verify-chain.js (Node) and the Tower (WebCrypto).

import { createHash } from "node:crypto";

export function stableStringify(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(stableStringify).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + stableStringify(v[k])).join(",") + "}";
}

export const GENESIS = "gc-genesis";

export function eventHash(prevHash, kind, actionId, payload) {
  return createHash("sha256")
    .update(`${prevHash}|${kind}|${actionId ?? ""}|${stableStringify(payload)}`)
    .digest("hex");
}

export function verifyChain(events) {
  // events ordered by seq ascending
  let prev = GENESIS;
  for (const e of events) {
    if (e.prev_hash !== prev) return { ok: false, brokenAt: e.seq, why: "prev_hash mismatch" };
    const h = eventHash(e.prev_hash, e.kind, e.action_id, e.payload);
    if (h !== e.hash) return { ok: false, brokenAt: e.seq, why: "hash mismatch (payload altered)" };
    prev = e.hash;
  }
  return { ok: true, length: events.length, head: prev };
}
