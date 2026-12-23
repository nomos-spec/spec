// A second checker for the NOMOS-SPEC-012 vectors, written separately from reference.py, in Node
// with only its built-in crypto and this repository's RFC 8785 serializer.
//   node enforcement-vectors/check.mjs enforcement-vectors/vectors.json
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { jcs } from "../query-statement-vectors/jcs.mjs";

const sha = (s) => createHash("sha256").update(Buffer.from(s, "utf8")).digest("hex");
const callDigest = (tool, args) => sha(jcs({ tool, args }));
const OUT = { AUTHORIZED: "allowed", DENIED: "denied", ESCALATED: "escalated", INCOMPLETE: "incomplete" };
const auditHash = (c) => "sha256:" + sha(jcs({ artifact: c.artifact_seal_hash, tool: c.tool, inputs: c.inputs, outcome: OUT[c.verdict], rule: c.rule, ...(c.binding_digest !== undefined ? { bindings: c.binding_digest } : {}) }));

function governs(b, gateway, key) {
  if (b === null) return gateway ? { governed: true, mode: "enforce" } : { governed: false, mode: null };
  const t = b.tools?.[key];
  if (!t || Object.keys(t.facts ?? {}).length === 0) return { governed: false, mode: null };
  return { governed: true, mode: b.reviewed ? "enforce" : "observe" };
}

function usable(c) {
  const a = c.approval;
  const people = new Set(a.approvers.filter((x) => x.kind === "person" && x.roles.includes(c.required.role)).map((x) => x.id));
  return c.evaluation === "ESCALATED"
    && a.call_digest === callDigest(c.call.tool, c.call.args)
    && a.policy === c.policy && a.artifact === c.artifact
    && people.size >= c.required.count
    && a.state === "approved" && Date.parse(c.now) < Date.parse(a.expires_at)
    && !c.revoked_since;
}

// §3.6: lower is stricter.
const ORDER = ["denied", "not_completed", "incomplete", "escalated", "authorized"];
function decide(policies, failOpen) {
  const observed = policies.filter((p) => p.mode === "observe").map((p) => p.policy).sort();
  const base = { observed, fail_open_used: [], consume: [] };
  if (policies.length === 0) return { runs: true, decided_by: "not_governed", ...base };
  const enforced = policies.filter((p) => p.mode === "enforce");
  if (enforced.length === 0) return { runs: true, decided_by: "observe", ...base };
  const level = (p) => {
    const a = p.answer;
    if (a.failure) {
      if (a.failure === "unavailable" && failOpen) { base.fail_open_used.push(p.policy); return "authorized"; }
      return "not_completed";
    }
    if (a.verdict === "DENIED") return "denied";
    if (a.verdict === "ESCALATED") return p.approval === "rejected" ? "denied" : "escalated";
    return a.verdict === "INCOMPLETE" ? "incomplete" : "authorized";
  };
  const levels = enforced.map((p) => [p, level(p)]);
  base.fail_open_used.sort();
  const decided = ORDER[Math.min(...levels.map(([, l]) => ORDER.indexOf(l)))];
  if (decided === "escalated") {
    const esc = levels.filter(([, l]) => l === "escalated").map(([p]) => p);
    const all = esc.every((p) => p.approval === "usable");
    return { runs: all, decided_by: decided, ...base, consume: all ? esc.map((p) => p.policy).sort() : [] };
  }
  return { runs: decided === "authorized", decided_by: decided, ...base };
}

function setup(computer, user) {
  const eff = {};
  for (const [n, s] of Object.entries(user?.policies ?? {})) eff[n] = { binding: s.binding, service: s.service, from: "user" };
  for (const [n, s] of Object.entries(computer?.policies ?? {})) eff[n] = { binding: s.binding, service: s.service, from: "computer" };
  return eff;
}

const canon = (o) => jcs(o);
const v = JSON.parse(readFileSync(process.argv[2], "utf8"));
let n = 0, bad = 0;
const check = (sec, c, got) => { n++; if (canon(got) !== canon(c.expected)) { bad++; console.log(`FAIL ${sec}/${c.name}: expected ${canon(c.expected)}, got ${canon(got)}`); } };
for (const c of v.call_digests) check("call_digests", c, callDigest(c.tool, c.args));
for (const c of v.audit_hashes) check("audit_hashes", c, auditHash(c));
for (const c of v.governed) check("governed", c, governs(c.binding_file, c.gateway, c.tool_key));
for (const c of v.approvals) check("approvals", c, { usable: usable(c) });
for (const c of v.decisions) check("decisions", c, decide(c.policies, c.fail_open_when_unavailable));
for (const c of v.setups) check("setups", c, setup(c.computer, c.user));
console.log(`${n - bad}/${n} enforcement vectors pass`);
process.exit(bad ? 1 : 0);
