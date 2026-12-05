// NOMOS-SPEC-010 0.4.0 §6a: a second, independent checker for detached signatures, classical or dual,
// written from the specification text (SPEC-004 §2.3, SPEC-005 §2.4, SPEC-013 §2–§3, SPEC-014 §2.1–§2.2).
// Node's built-in crypto only (Node 24 for ML-DSA); shares no code with python/nomosprotocol.
//
//   node detached-vectors/check.mjs [vectors.json]

import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { verify } from '../suite-vectors/suite.mjs';
import { jcs } from '../query-statement-vectors/jcs.mjs';

const CLASSICAL = ['Ed25519', 'ES256', 'ES384', 'ES512'];
const enc = (v) => Buffer.from(jcs(v), 'utf8');

// The classical suite a key fixes (SPEC-010 §3.3), from its canonical SPKI length.
function suiteOfKey(pem) {
  const der = Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
  return { 44: 'Ed25519', 91: 'ES256', 120: 'ES384', 158: 'ES512' }[der.length] ?? null;
}
const kidOf = (pem) => createHash('sha256').update(Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64')).digest('base64url').slice(0, 16);

// §6a: the verifying key decides what is required, never the object.
function detached(payload, obj, key, sig = 'signature', pqSig = 'pq_signature') {
  if (!obj || typeof obj !== 'object') return [false, 'bad_encoding'];
  if (!CLASSICAL.includes(obj.algorithm)) return [false, ['ML-DSA-65', 'ML-DSA-87', 'WebAuthn-ES256'].includes(obj.algorithm) ? 'suite_key_mismatch' : 'unknown_suite'];
  const [ok, reason] = verify(obj.algorithm, key.public_key_pem, payload, { signature: obj[sig] });
  if (!ok) return [false, reason];
  const hasPq = 'pq_algorithm' in obj || pqSig in obj;
  if (!key.pq_public_key_pem) return hasPq ? [false, 'unexpected_pq_signature'] : [true, null];
  if (obj[pqSig] == null) return [false, 'dual_signature_required'];
  if (obj.pq_algorithm !== key.pq_algorithm) return [false, 'pq_level'];
  return verify(key.pq_algorithm, key.pq_public_key_pem, payload, { signature: obj[pqSig] });
}

const strip = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => !['algorithm', 'kid', 'signature', 'pq_algorithm', 'pq_signature'].includes(k)));

function check(c) {
  const o = c.object, key = c.key;
  switch (c.kind) {
    case 'attestation': {
      const { artifact_hash, artifact_version, attester, statement, attested_at } = o;
      return detached(enc({ artifact_hash, artifact_version, attester, statement, attested_at }), o, key);
    }
    case 'query_statement': return detached(enc(o.statement), o, key, 'value', 'pq_value');
    case 'catalogue': return detached(enc(strip(o)), o, key);
    case 'exchange_head':
    case 'registrar_head': return detached(enc({ log: c.log, size: o.size, hash: o.hash, at: o.at }), o, key);
    case 'registrar_key_entry': {
      const e = o.entry;
      if (kidOf(e.public_key_pem) !== o.name) return [false, 'rotation_invalid'];
      const p = { log: c.log, seq: o.seq, prev_hash: o.prev_hash, kid: o.name, public_key_pem: e.public_key_pem };
      if ('pq_public_key_pem' in e || 'pq_algorithm' in e) Object.assign(p, { pq_algorithm: e.pq_algorithm, pq_public_key_pem: e.pq_public_key_pem });
      // 0.4.0 entries name no suite: the key in force fixes it, for both halves (SPEC-014 §2.2).
      const signed = { algorithm: suiteOfKey(key.public_key_pem), signature: e.signature };
      if ('pq_signature' in e) Object.assign(signed, { pq_algorithm: key.pq_algorithm, pq_signature: e.pq_signature });
      return detached(enc(p), signed, key);
    }
    default: return [false, 'unknown_kind'];
  }
}

const vectors = JSON.parse(readFileSync(process.argv[2] ?? new URL('./vectors.json', import.meta.url), 'utf8'));
let passed = 0, failed = 0;
for (const c of vectors.cases) {
  const [ok, reason] = check(c);
  if (ok === c.expected.valid && reason === c.expected.reason) { passed++; console.log(`  ok    ${c.name}`); }
  else { failed++; console.log(`  FAIL  ${c.name}: got ${ok}/${reason}, expected ${c.expected.valid}/${c.expected.reason}`); }
}
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
