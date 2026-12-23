# NOMOS-SPEC-010: Signature Suites

**Status:** Active (as of 0.3.0). The 0.4.0 addition (§6a, dual signatures on every detached signed object) is Draft until an independent implementation passes its vectors (`detached-vectors/`)
**Version:** 0.4.0
**Proposed:** 2026-10-26 (RFC-0001, accepted)
**Active since:** 2026-12-23: a second, independent implementation passed all 71 suite vectors (§8)
**Authors:** Safehaven AI Corp. / NOMOS Protocol Working Group
**Used by:** NOMOS-SPEC-007 rev. 1.9, NOMOS-SPEC-008 0.6.0, NOMOS-SPEC-009. The suites added in 0.3.0 are to be adopted by the specifications that define each object, as proposed in RFC-0002 (dual signatures)

---

## Abstract

Every signature a NOMOS verifier accepts is made under one of seven suites: `Ed25519`, `ES256`,
`ES384`, `ES512`, `ML-DSA-65`, `ML-DSA-87` and `WebAuthn-ES256`. This specification defines them once, so that every NOMOS specification that
verifies a signature applies the same rules: which key types exist, which bytes are signed, how a
signature is encoded, and when a signature is refused.

It exists because the keys that confer authority must stay in their holders' custody. Issuers and
witnesses hold keys in KMS and HSM products, where Ed25519 support is uneven and ECDSA P-256 is
universal; approvers hold passkeys, which sign through WebAuthn. A protocol that accepted only
Ed25519 would push key custody onto whoever could produce Ed25519 signatures, which in practice
means the platform.

Version 0.3.0 adds two kinds of suite. `ES384` and `ES512` are ECDSA on P-384 and P-521, for
institutions that require curves stronger than P-256 and Ed25519 (NSA CNSA 1.0, for example,
requires P-384). `ML-DSA-65` and `ML-DSA-87` are the NIST post-quantum signature standard (FIPS 204), so
that the objects that must stay trustworthy for years (roots, seals, certificates, revocations) do
not rest only on elliptic curves, which a quantum computer would break. RFC-0002 lets those objects
carry an elliptic-curve and an ML-DSA signature together, both of which must verify.

## 1. Terminology

The key words MUST, MUST NOT, SHOULD and MAY are to be read as in RFC 2119.

- **Payload:** the bytes a NOMOS specification says are signed, always
  `JCS(<object fields named by that specification>)` (RFC 8785).
- **Suite:** a named rule set that fixes a key type, the message derived from a payload, and a
  signature encoding.
- **SPKI:** a SubjectPublicKeyInfo structure (RFC 5280 §4.1.2.7), DER-encoded, carried as PEM.

## 2. The registry (normative)

| Suite | Key type | Message signed | Signature encoding |
|---|---|---|---|
| `Ed25519` | Ed25519 (RFC 8410, OID 1.3.101.112) | The payload | 64 bytes, base64 (RFC 4648 §4), padded |
| `ES256` | ECDSA P-256 (RFC 5480: id-ecPublicKey, namedCurve prime256v1) | SHA-256 of the payload, per ECDSA (FIPS 186-5) | IEEE P1363: `r ‖ s`, each a 32-byte big-endian integer; 64 bytes, base64 |
| `ES384` | ECDSA P-384 (RFC 5480: id-ecPublicKey, namedCurve secp384r1) | SHA-384 of the payload, per ECDSA (FIPS 186-5) | IEEE P1363: `r ‖ s`, each a 48-byte big-endian integer; 96 bytes, base64 |
| `ES512` | ECDSA P-521 (RFC 5480: id-ecPublicKey, namedCurve secp521r1) | SHA-512 of the payload, per ECDSA (FIPS 186-5) | IEEE P1363: `r ‖ s`, each a 66-byte big-endian integer; 132 bytes, base64 |
| `ML-DSA-65` | ML-DSA-65 (FIPS 204; RFC 9881, OID 2.16.840.1.101.3.4.3.18) | The payload, by pure ML-DSA with an empty context string (§4.2) | The FIPS 204 encoding; 3,309 bytes, base64 |
| `ML-DSA-87` | ML-DSA-87 (FIPS 204; RFC 9881, OID 2.16.840.1.101.3.4.3.19) | The payload, by pure ML-DSA with an empty context string (§4.2) | The FIPS 204 encoding; 4,627 bytes, base64 |
| `WebAuthn-ES256` | ECDSA P-256, as above | `authenticator_data ‖ SHA-256(client_data_json)` (§5) | ASN.1 DER `Ecdsa-Sig-Value` (RFC 3279 §2.2.3), base64url (RFC 4648 §5) |

Every base64 and base64url value MUST be in its canonical encoding: a verifier decodes it,
re-encodes it, and rejects it (`bad_encoding`) unless the result is identical. Otherwise one
signature would have several encodings.

The registry is closed. A verifier MUST reject a signature whose suite is not in this table. There
is no `none` suite, no negotiation and no fallback: a signature that fails under its declared suite
MUST NOT be retried under another.

The specification that defines an object states which suites it accepts for that object.
`WebAuthn-ES256` is defined for consent statements only (NOMOS-SPEC-008 0.6.0 §4).

A suite added in 0.3.0 is accepted for an object only once the specification that defines the
object lists it; until then a verifier rejects it for that object as it would any other suite the
object does not accept. A verifier that implements 0.2.0 rejects the new suites as `unknown_suite`.
That is intended: an older verifier fails closed rather than skip a signature it cannot check.

`ML-DSA-44` is not registered. It is NIST security category 2, below the level a long-lived NOMOS
key needs, and no regime that requires post-quantum signatures asks for it.

## 3. Keys (normative)

### 3.1 Canonical encoding

A key has exactly one encoding, and therefore exactly one key id. The canonical encodings are fixed
byte for byte, so that no library's re-encoding behaviour can decide which keys exist:

| Key type | DER SubjectPublicKeyInfo | Length |
|---|---|---|
| Ed25519 | `302a300506032b6570032100` followed by the 32-byte public key | 44 bytes |
| P-256 | `3059301306072a8648ce3d020106082a8648ce3d03010703420004` followed by the 32-byte X and 32-byte Y coordinates | 91 bytes |
| P-384 | `3076301006072a8648ce3d020106052b81040022036200` followed by `04`, the 48-byte X and the 48-byte Y coordinates | 120 bytes |
| P-521 | `30819b301006072a8648ce3d020106052b8104002303818600` followed by `04`, the 66-byte X and the 66-byte Y coordinates | 158 bytes |
| ML-DSA-65 | `308207b2300b0609608648016503040312038207a100` followed by the 1,952-byte FIPS 204 public key | 1,974 bytes |
| ML-DSA-87 | `30820a32300b060960864801650304031303820a2100` followed by the 2,592-byte FIPS 204 public key | 2,614 bytes |

The ML-DSA forms are RFC 9881's: the OID with absent parameters, and the raw FIPS 204 public key as
the BIT STRING contents.

A verifier MUST base64-decode the PEM body (canonically, §2) and reject the key (`invalid_key`)
unless the DER is exactly one of these forms. For P-256, P-384 and P-521 it MUST also reject a point
that is not on the curve. Every byte string of the stated length is a valid ML-DSA public key
(FIPS 204 `pkDecode` has no failure case), so an ML-DSA key needs no further check. For Ed25519 it MUST also reject the 32-byte public key `A` (`invalid_key`) unless all of
these hold:

1. `A` is the canonical encoding of a point: its 255-bit `y` is less than p = 2^255 − 19, and the
   sign bit is not set when `x` = 0.
2. `A` decodes to a point on the curve.
3. That point is not of small order. Equivalently, `A` is none of the eight canonical encodings of
   points of order 1, 2, 4 or 8:
   - `0100…00`;
   - `ecff…ff7f`;
   - `0000…00` and `0000…0080`;
   - `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05`, and the same with its last
     byte `85`;
   - `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a`, and the same with its last
     byte `fa`.

Rule 3 is not optional hardening. Under a small-order key, a signature with `R` of small order and
`S = 0` verifies against *every* message, and widely deployed libraries (OpenSSL among them)
accept it. Another library may reject the same signature. Without this rule, two conformant
verifiers would disagree about whether a signature is genuine. And a parent careless enough to
certify such a key would have delegated authority to anyone at all. Checking the key at load
makes every verifier reject it identically, before any signature is read. A compressed point, explicit curve parameters, a key of any other type, or any other
alternative encoding is rejected with the same reason, whatever a cryptographic library would
accept or re-emit. One reason for every such key means no verifier has to classify a key it
rejects, and no two verifiers can disagree about how.

### 3.2 Key ids

A key id is `base64url(SHA-256(SPKI DER))`, unpadded, first 16 characters, unchanged from
NOMOS-SPEC-001 §8.4.

### 3.3 Suite and key type must agree

A verifier MUST determine the key's type from its SPKI and MUST reject a signature whose declared
suite does not belong to that type:

| Key type | Suites |
|---|---|
| Ed25519 | `Ed25519` |
| P-256 | `ES256`, `WebAuthn-ES256` |
| P-384 | `ES384` |
| P-521 | `ES512` |
| ML-DSA-65 | `ML-DSA-65` |
| ML-DSA-87 | `ML-DSA-87` |
 The key decides what it can be; a field in a signed object cannot change that.

## 4. ECDSA and ML-DSA signatures (normative)

### 4.1 `ES256`, `ES384` and `ES512`

| Suite | Curve | Hash | Signature length | Group order `n` |
|---|---|---|---|---|
| `ES256` | P-256 | SHA-256 | 64 bytes | FIPS 186-5, P-256 |
| `ES384` | P-384 | SHA-384 | 96 bytes | FIPS 186-5, P-384 |
| `ES512` | P-521 | SHA-512 | 132 bytes | FIPS 186-5, P-521 |

A verifier MUST reject an ECDSA signature unless:

1. it decodes to exactly the suite's signature length, split into `r` and `s` of equal length;
2. `r` and `s` are each in `[1, n − 1]`, where `n` is the curve's group order;
3. `s ≤ n / 2` (low-S);
4. it verifies over the suite's hash of the payload under the key.

**Why low-S.** ECDSA signatures are malleable: if `(r, s)` verifies, so does `(r, n − s)`. Some
NOMOS digests cover signature bytes (the testimony digest, NOMOS-SPEC-008 §4.3), so a malleable
signature would let anyone alter a digest without altering any fact. Requiring low-S gives each
signed object exactly one valid encoding. A signer whose implementation produces high-S signatures
MUST replace `s` with `n − s` before publishing.

### 4.2 `ML-DSA-65` and `ML-DSA-87`

A verifier MUST reject an ML-DSA signature unless:

1. it decodes to exactly 3,309 bytes (`ML-DSA-65`) or 4,627 bytes (`ML-DSA-87`);
2. it verifies under the key by `ML-DSA.Verify` of FIPS 204 (Algorithm 3), with the payload as the
   message and the empty string as the context. A signature whose encoding FIPS 204 `sigDecode`
   rejects (a malformed hint) does not verify.

**Pure ML-DSA, empty context.** NOMOS signs the payload itself, never a pre-hash (HashML-DSA is a
different algorithm under FIPS 204 §5.4 and is not accepted). The context string is empty because
RFC 9881 and RFC 9964 fix it so, and because KMS products sign with an empty context. Domain
separation comes from the payload: every NOMOS payload is the JCS of an object whose fields name
what it is, so no two kinds of statement share signed bytes.

**Hedged or deterministic.** FIPS 204 allows both. Verification is the same, so a verifier accepts
either. Hedged signing (the FIPS 204 default) is RECOMMENDED.

**One valid encoding.** ML-DSA is designed to be strongly unforgeable (FIPS 204 §3.1): from a valid signature no one but the key
holder can produce a different valid signature on the same payload. A digest that covers ML-DSA
signature bytes therefore cannot be altered without the key, as low-S ensures for ECDSA. Two
signatures by the key holder on the same payload differ when signing is hedged; each is a
distinct signed object, as two `Ed25519` signatures made at different times would be.

## 5. `WebAuthn-ES256` signatures (normative)

A `WebAuthn-ES256` signature is a WebAuthn assertion (W3C Web Authentication, Level 2 or later)
whose challenge commits to a NOMOS payload. The signed object carries three fields:
`authenticator_data`, `client_data_json` and `signature`, each base64url, unpadded.

A verifier MUST reject the signature unless:

1. `client_data_json` decodes to UTF-8 and parses as a JSON object;
2. its `type` is exactly `"webauthn.get"`;
3. its `challenge` is exactly `base64url(SHA-256(payload))`, unpadded;
4. `authenticator_data` is at least 37 bytes long;
5. its flags byte (offset 32) has the user-present bit (`0x01`) **and** the user-verified bit
   (`0x04`) set;
6. `signature` is a valid DER `Ecdsa-Sig-Value` that verifies, under the key, over
   `authenticator_data ‖ SHA-256(client_data_json)`, where `client_data_json` is the exact decoded
   bytes, not a re-serialization.

**User verification is required.** A user-present-only assertion proves that someone touched a
device, not that its owner approved. NOMOS consents are approvals by a person in a role, so the
device must have verified the person (biometric or PIN).

**Origin and relying-party id.** WebAuthn binds a credential to the website that registered it, and
the browser and authenticator enforce that binding. A NOMOS verifier does not need it for
correctness, because the key itself is certified (NOMOS-SPEC-007) and the challenge binds the exact
payload. A verifier SHOULD record `client_data_json.origin` for audit.

**No low-S rule.** The authenticator chooses the encoding, and WebAuthn signatures are not part of
any NOMOS digest.

**The signature counter is not checked.** Counters are unreliable across synced passkeys, and a
cloned credential is addressed by key revocation (NOMOS-SPEC-007 §5).

## 6. Signing (normative for producers)

- `Ed25519` signers sign the payload bytes.
- `ES256`, `ES384` and `ES512` signers MUST output the P1363 encoding with low-S. Deterministic
  nonces (RFC 6979) are RECOMMENDED; the verifier cannot tell the difference, but determinism
  removes a class of nonce failures.
- `ML-DSA-65` and `ML-DSA-87` signers sign the payload by pure ML-DSA with an empty context. A
  signer whose interface limits message length MAY compute the FIPS 204 message representative μ
  outside the key's module and have the module sign μ ("external μ", FIPS 204 Algorithm 7, line 6);
  the signature is identical to one over the full payload.
- `WebAuthn-ES256` signatures are produced by the approver's authenticator through
  `navigator.credentials.get`, with `challenge` set to `SHA-256(payload)` and
  `userVerification: "required"`.

A NOMOS signer never needs the private key outside its custody: the ECDSA suites and `Ed25519`
are supported by common KMS and HSM interfaces, ML-DSA by a growing number of them, and
`WebAuthn-ES256` keys never leave the authenticator. A registry entry is not a claim that every
custody product offers it; a signer chooses a suite its custody supports.

## 6a. Dual signatures on detached objects (normative, 0.4.0)

RFC-0002 gave seals, certificates, Act statements and revocations two signatures when the key that
signs them is dual. This section gives every other signed NOMOS object the same rule, so a
specification adopts it by naming this section instead of restating it. It applies to any object
that carries a detached signature: an `algorithm`, a key id and a signature over the JCS of a
payload that excludes them (NOMOS-SPEC-004 attestations, NOMOS-SPEC-005 query statements,
NOMOS-SPEC-013 catalogues, NOMOS-SPEC-014 heads and key entries, and any later object).

**A dual key.** A dual key is a classical key (`Ed25519`, `ES256`, `ES384` or `ES512`) and an ML-DSA
key held together and named by the classical key's kid. Where a signer publishes its keys (for
example `/.well-known/nomos-signing-keys`, NOMOS-SPEC-001 §8.4), a dual key's entry carries
`pq_algorithm` (`ML-DSA-65` or `ML-DSA-87`) and `pq_public_key_pem` beside the classical key. A key
id never changes meaning: a key is dual from its first publication or never (a dual key is always
a new key, RFC-0002 §11).

**Producing.** A dual key signs the payload with both halves. The object carries, beside its
classical signature, `pq_algorithm` and the ML-DSA signature over the same payload bytes. The
ML-DSA signature member is `pq_signature`, or `pq_value` in an object whose classical signature
member is named `value` (NOMOS-SPEC-005). The payload excludes every signature member, classical
and ML-DSA alike: where a specification says the signature is over the object without `algorithm`,
`kid` and `signature`, the payload also excludes `pq_algorithm` and `pq_signature`.

**Verifying.** The verifying key decides what is required, never the object:

1. Resolve the key id to the key the verifier trusts for it. Verify the classical signature under
   the classical key's suite (§2–§4).
2. If that key is dual, the object MUST carry `pq_algorithm` equal to the key's published
   `pq_algorithm` and an ML-DSA signature that verifies under the key's ML-DSA public key over the
   same payload. A missing ML-DSA signature is `dual_signature_required`; a different
   `pq_algorithm` is `pq_level`; a signature that does not verify is `bad_signature`.
3. If that key is classical, an object that carries `pq_algorithm` or an ML-DSA signature is
   refused: `unexpected_pq_signature`. A verifier MUST NOT ignore the extra members, or a stripped
   or added half would go unnoticed in a later reading.

An object signed by a dual key is valid only when both signatures verify. Removing the ML-DSA
signature does not turn it into a valid classical object, because the verifier, not the object,
knows the key is dual. A specification MAY require `ML-DSA-87` for a purpose (NOMOS-SPEC-007 rev.
1.12.0 does for keys that certify, seal or revoke); otherwise either level is accepted.

## 7. Errors

A specification that verifies a signature reports failure in its own terms (for example
`CONSENT_INVALID` with reason `bad_signature`). The reasons below are the ones this specification
defines, and a consuming specification MUST pass them through unchanged.

| Reason | Meaning |
|---|---|
| `unknown_suite` | The declared suite is not in the registry |
| `suite_key_mismatch` | The suite does not belong to the key's type |
| `invalid_key` | The key is not exactly one of the canonical forms of §3.1 |
| `bad_encoding` | The signature or a WebAuthn field cannot be decoded as required |
| `high_s` | An ECDSA signature is not low-S |
| `bad_client_data` | `client_data_json` is not JSON, or its `type` is wrong |
| `challenge_mismatch` | The WebAuthn challenge does not commit to this payload |
| `user_not_verified` | The user-present or user-verified flag is not set |
| `bad_signature` | The signature does not verify |
| `dual_signature_required` | The key is dual and the object lacks its ML-DSA signature (§6a) |
| `pq_level` | The object's `pq_algorithm` is not the dual key's published level (§6a) |
| `unexpected_pq_signature` | The key is classical and the object carries an ML-DSA signature (§6a) |

## 8. Conformance

`suite-vectors/vectors-0.3.0.json` (71 cases) contains a vector for every rule above, generated by
`suite-vectors/generate-0.3.0.py` from published seeds and checked by the Python reference
(`suite-vectors/check.py`) and by an independent Node verifier (`suite-vectors/check.mjs`). It
holds every 0.2.0 case and the cases for the suites 0.3.0 adds. One 0.2.0 case changes its expected
result: `key_p384`, an `ES256` signature under a P-384 key, was `invalid_key` and is now
`suite_key_mismatch`, because a P-384 key is valid in 0.3.0.

`suite-vectors/vectors.json` (30 cases) is the 0.2.0 set, unchanged, for 0.2.0 verifiers.

ECDSA vectors use RFC 6979 nonces. ML-DSA signing may be hedged (§4.2), so the ML-DSA signatures
are generated once and kept in `suite-vectors/mldsa-signatures.json`; the generator reuses each
after checking that it still verifies, so the file is byte-identical on every run. A
conformant verifier passes every vector. The keys in the vectors are test keys derived from
published seeds; they MUST NOT be used as trust material.

**Independent implementation (2026-12-23).** [`1OF1Research/nomos-verifier`](https://github.com/1OF1Research/nomos-verifier), a clean-room Rust
implementation by 1OF1 Research, passes all 71 cases of `suite-vectors/vectors-0.3.0.json`, including
every ML-DSA case, in its own CI against the file pinned by SHA-256 ([run 51115550188](https://github.com/1OF1Research/nomos-verifier/actions/runs/51115550188)). Its independence from the reference implementations is the implementer's own statement, documented in a dated build record (`record/` in its repository); its code was published in one sitting, so that record, not the git history, is the evidence. The authors checked that the vector files its CI fetches are byte-identical to this repository's, read its test harness, and confirmed that every verdict comes from its own verifier and is compared against the published `expected`. It does not
cover §6a (`detached-vectors/`), which stays Draft.

## 9. Security considerations

- **Algorithm confusion.** The suite is checked against the key's own type (§3.3), never chosen by
  the object alone, so a signature cannot be reinterpreted under a weaker or different algorithm.
- **Cross-protocol use of one key.** A P-256 key could in principle sign both raw `ES256` payloads
  and WebAuthn assertions. NOMOS-SPEC-007 rev. 1.9 §3.6 separates them: a key may use
  `WebAuthn-ES256` only if its certificate chain says so, and then nothing else.
- **Quantum computers.** `Ed25519` and every ECDSA suite would be broken by a large quantum
  computer. The ML-DSA suites are designed to resist one. NIST IR 8547 deprecates quantum-vulnerable
  signatures after 2030 and disallows them after 2035. Objects that must stay trustworthy beyond
  that (roots, seals, certificates, revocations, attestations and retained evidence) should carry an
  ML-DSA signature, alongside an elliptic-curve signature as RFC-0002 describes.
- **Size.** An `ML-DSA-87` key is 2,614 bytes and a signature 4,627 bytes, against 44 and 64 for
  `Ed25519`. Consuming specifications check that their length limits admit them.
- **What this does not cover.** Whether a key is authorized to sign a given object is decided by
  the calling specification and NOMOS-SPEC-007, not here. This specification only decides whether
  a signature is a valid signature by a key.

## Changelog

- **Active (2026-12-23).** Status Draft → Active as of 0.3.0, text unchanged; §6a (0.4.0) stays Draft (§8).

- **0.4.0** — §6a: one rule for dual signatures on every detached signed object (attestations,
  query statements, catalogues, registrar heads and key entries): a dual key adds `pq_algorithm`
  and `pq_signature` (`pq_value` beside `value`) over the same payload, the verifying key decides
  whether both are required, and three reasons are added to §7. Vectors in
  `detached-vectors/vectors.json`. Suites and earlier vectors unchanged.

- **0.3.0** — Four suites: `ES384` and `ES512` (ECDSA on P-384 and P-521, low-S, P1363), and
  `ML-DSA-65` and `ML-DSA-87` (FIPS 204 pure ML-DSA, empty context, RFC 9881 key encoding). §3.1
  canonical encodings, §3.3 key-type table and §4 rules extended; `ES256` rules unchanged. Each
  object's own specification decides when it accepts the new suites (RFC-0002). 71 vectors in
  `suite-vectors/vectors-0.3.0.json`, passed by the Python reference and an independent Node
  verifier: every 0.2.0 case (`key_p384` now `suite_key_mismatch`) and 41 new. The 0.2.0 vector
  file is unchanged.

- **0.2.0** — Ed25519 public key validity (§3.1): canonical encoding, on the curve, not of small
  order. Found by differential testing of two implementations. OpenSSL accepts a signature that
  verifies under the identity key against any message, and @noble/curves rejects it. Three vectors
  added: a small-order key, a non-canonical encoding, a point not on the curve. Signatures are
  unchanged.

- **0.1.0** — Initial draft (RFC-0001).
