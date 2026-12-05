// NOMOS-SPEC-010: a second, independent verifier, written from the specification text alone.
// Node's built-in crypto only; shares no code with python/nomosprotocol/suites.py.
//
//   node check.mjs vectors-0.3.0.json
//
// Implements NOMOS-SPEC-010 0.3.0. Node 24.6 or later (ML-DSA in node:crypto).
import { readFileSync } from 'node:fs';
import { verify } from './suite.mjs';

const vectors = JSON.parse(readFileSync(process.argv[2] ?? 'vectors-0.3.0.json', 'utf8'));
let passed = 0, failed = 0;
for (const c of vectors.cases) {
  const [ok, reason] = verify(c.suite, c.public_key_pem, Buffer.from(c.payload_b64, 'base64'), c.proof);
  if (ok === c.expected.ok && reason === c.expected.reason) { passed++; console.log(`  ok    ${c.name}`); }
  else { failed++; console.log(`  FAIL  ${c.name}: got ok=${ok} reason=${reason}, expected ${JSON.stringify(c.expected)}`); }
}
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
