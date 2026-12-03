// NOMOS-SPEC-010: a second, independent verifier, written from the specification text alone.
// Node's built-in crypto only; shares no code with python/nomosprotocol/suites.py.
//
//   node check.mjs vectors-0.3.0.json
//
// Implements NOMOS-SPEC-010 0.3.0. Node 24.6 or later (ML-DSA in node:crypto).
import { readFileSync } from 'node:fs';
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';

const SUITES = new Set(['Ed25519', 'ES256', 'ES384', 'ES512', 'ML-DSA-65', 'ML-DSA-87', 'WebAuthn-ES256']);
const N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
// §4.1: suite -> signature length, group order (FIPS 186-5), hash
const ECDSA = {
  ES256: [64, N, 'sha256'],
  ES384: [96, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973n, 'sha384'],
  ES512: [132, 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409n, 'sha512'],
};
// §4.2: suite -> signature length
const MLDSA = { 'ML-DSA-65': 3309, 'ML-DSA-87': 4627 };
// §3.1, 0.3.0: [type, SPKI prefix (hex), total DER length]
const FORMS = [
  ['P-384', '3076301006072a8648ce3d020106052b8104002203620004', 120],
  ['P-521', '30819b301006072a8648ce3d020106052b810400230381860004', 158],
  ['ML-DSA-65', '308207b2300b0609608648016503040312038207a100', 1974],
  ['ML-DSA-87', '30820a32300b060960864801650304031303820a2100', 2614],
];
const sha256 = (b) => createHash('sha256').update(b).digest();
const ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const P256_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004', 'hex');

// canonical base64 (§2): decode, re-encode, require identity
function b64(s) {
  if (typeof s !== 'string' || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return null;
  const raw = Buffer.from(s, 'base64');
  return raw.toString('base64') === s ? raw : null;
}
function b64url(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  const raw = Buffer.from(s, 'base64url');
  return raw.toString('base64url') === s ? raw : null;
}

// keys (§3): decode PEM, require the DER to be the key's canonical SPKI
function loadKey(pem) {
  if (typeof pem !== 'string') return { reason: 'invalid_key' };
  const m = pem.match(/^\s*-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----\s*$/);
  if (!m) return { reason: 'invalid_key' };
  const der = b64(m[1].replace(/\s+/g, ''));
  if (!der) return { reason: 'invalid_key' };
  // §3.1: the exact canonical bytes, never a library's re-encoding.
  let type;
  if (der.length === 44 && der.subarray(0, 12).equals(ED25519_PREFIX)) {
    if (!ed25519PointValid(der.subarray(12))) return { reason: 'invalid_key' };
    type = 'Ed25519';
  }
  else if (der.length === 91 && der.subarray(0, 27).equals(P256_PREFIX)) type = 'P-256';
  else {
    const f = FORMS.find(([, hex, len]) => der.length === len && der.subarray(0, hex.length / 2).equals(Buffer.from(hex, 'hex')));
    if (!f) return { reason: 'invalid_key' };
    type = f[0];
  }
  let key;
  try { key = createPublicKey({ key: der, format: 'der', type: 'spki' }); } catch { return { reason: 'invalid_key' }; }
  return { type, key };
}

// §3.1: an Ed25519 key must be canonical, on the curve and not of small order.
const P = 2n ** 255n - 19n;
const modpow = (b, e, m) => { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; };
const D = (-121665n * modpow(121666n, P - 2n, P)) % P + P;
const SMALL_ORDER = new Set([
  '0100000000000000000000000000000000000000000000000000000000000000', 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  '0000000000000000000000000000000000000000000000000000000000000000', '0000000000000000000000000000000000000000000000000000000000000080',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05', '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a', 'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa']);
function ed25519PointValid(a) {
  if (SMALL_ORDER.has(a.toString('hex'))) return false;
  const le = Buffer.from(a).reverse();
  const sign = BigInt(a[31] >> 7);
  const y = BigInt('0x' + le.toString('hex')) & ((1n << 255n) - 1n);
  if (y >= P) return false;
  const x2 = ((y * y - 1n) % P + P) * modpow((D * y * y + 1n) % P, P - 2n, P) % P;
  if (x2 === 0n) return sign === 0n;
  let x = modpow(x2, (P + 3n) / 8n, P);
  if ((x * x - x2) % P !== 0n) x = x * modpow(2n, (P - 1n) / 4n, P) % P;
  return (x * x - x2) % P === 0n;
}

const SUITES_FOR = { 'Ed25519': ['Ed25519'], 'P-256': ['ES256', 'WebAuthn-ES256'], 'P-384': ['ES384'], 'P-521': ['ES512'],
  'ML-DSA-65': ['ML-DSA-65'], 'ML-DSA-87': ['ML-DSA-87'] };

function verify(suite, pem, payload, proof) {
  if (!SUITES.has(suite)) return [false, 'unknown_suite'];
  const k = loadKey(pem);
  if (k.reason) return [false, k.reason];
  if (!SUITES_FOR[k.type].includes(suite)) return [false, 'suite_key_mismatch'];
  if (!proof || typeof proof !== 'object') return [false, 'bad_encoding'];

  if (suite === 'Ed25519') {
    const sig = b64(proof.signature);
    if (!sig || sig.length !== 64) return [false, 'bad_encoding'];
    return cryptoVerify(null, payload, k.key, sig) ? [true, null] : [false, 'bad_signature'];
  }
  if (ECDSA[suite]) {
    const [len, n, hash] = ECDSA[suite];
    const sig = b64(proof.signature);
    if (!sig || sig.length !== len) return [false, 'bad_encoding'];
    const r = BigInt('0x' + sig.subarray(0, len / 2).toString('hex')), s = BigInt('0x' + sig.subarray(len / 2).toString('hex'));
    if (r < 1n || r >= n || s < 1n || s >= n) return [false, 'bad_encoding'];
    if (s > n / 2n) return [false, 'high_s'];
    return cryptoVerify(hash, payload, { key: k.key, dsaEncoding: 'ieee-p1363' }, sig) ? [true, null] : [false, 'bad_signature'];
  }
  if (MLDSA[suite]) {
    const sig = b64(proof.signature);
    if (!sig || sig.length !== MLDSA[suite]) return [false, 'bad_encoding'];
    let ok = false;
    try { ok = cryptoVerify(null, payload, k.key, sig); } catch { ok = false; }   // pure ML-DSA, empty context
    return ok ? [true, null] : [false, 'bad_signature'];
  }
  // WebAuthn-ES256 (§5)
  const auth = b64url(proof.authenticator_data), cdj = b64url(proof.client_data_json), sig = b64url(proof.signature);
  if (!auth || !cdj || !sig) return [false, 'bad_encoding'];
  let client;
  try { client = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(cdj)); } catch { return [false, 'bad_client_data']; }
  if (!client || typeof client !== 'object' || Array.isArray(client) || client.type !== 'webauthn.get') return [false, 'bad_client_data'];
  if (client.challenge !== sha256(payload).toString('base64url')) return [false, 'challenge_mismatch'];
  if (auth.length < 37) return [false, 'bad_encoding'];
  const flags = auth[32];
  if (!(flags & 0x01) || !(flags & 0x04)) return [false, 'user_not_verified'];
  let ok;
  try { ok = cryptoVerify('sha256', Buffer.concat([auth, sha256(cdj)]), { key: k.key, dsaEncoding: 'der' }, sig); }
  catch { return [false, 'bad_encoding']; }
  return ok ? [true, null] : [false, 'bad_signature'];
}

const vectors = JSON.parse(readFileSync(process.argv[2] ?? 'vectors-0.3.0.json', 'utf8'));
let passed = 0, failed = 0;
for (const c of vectors.cases) {
  const [ok, reason] = verify(c.suite, c.public_key_pem, Buffer.from(c.payload_b64, 'base64'), c.proof);
  if (ok === c.expected.ok && reason === c.expected.reason) { passed++; console.log(`  ok    ${c.name}`); }
  else { failed++; console.log(`  FAIL  ${c.name}: got ok=${ok} reason=${reason}, expected ${JSON.stringify(c.expected)}`); }
}
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
