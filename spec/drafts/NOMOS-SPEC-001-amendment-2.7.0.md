# NOMOS-SPEC-001 Amendment 2.7.0: Seal Suites and Dual Seals

**Status:** Draft (proposed amendment)
**Version:** 2.7.0 (amends 2.6.0)
**Proposed:** 2026-12-03
**Authors:** Safehaven AI Corp. / NOMOS Protocol Working Group
**Uses:** NOMOS-SPEC-010 0.3.0, NOMOS-SPEC-007 rev. 1.12.0
**Implements:** [RFC-0002](../../proposals/RFC-0002-dual-signatures.md) (dual signatures)

---

## Abstract

§3.10 and §8.3 list `Ed25519 | RS256 | HMAC-SHA256` as seal algorithms. Two of the seals
implementations already make are missing from that list:

- `ES256` seals, which an institution's KMS key makes;
- seals checked under NOMOS-SPEC-010's rules, which a verifier applies.

This amendment does three things:

1. It names every seal suite.
2. It says that an ECDSA seal is checked under NOMOS-SPEC-010, so the encoding is P1363 and low-S,
   never DER.
3. It adds the dual seal of RFC-0002: an elliptic-curve signature and an ML-DSA-87 signature over
   the same bytes, both required. A seal that must stay trustworthy for years then does not rest
   on elliptic curves alone.

## §3.10 The seal object (amended)

```jsonc
{
  "status":                  "draft | sealed",
  "hash":                    "<hex SHA-256 of the canonical payload, excluding seal and attestations> | null",
  "canonicalization":        "JCS",
  "signed_by":               { "name": "...", "org_id": "...", "role": "...", "timestamp": "<ISO 8601 UTC>" } | null,
  "signature":               "<base64 signature over JCS({hash, signed_by})> | null",
  "signature_algorithm":     "Ed25519 | ES256 | ES384 | ES512 | RS256 | HMAC-SHA256",
  "kid":                     "<key id of the signing key>",
  // a dual seal (§8.3a) also carries:
  "pq_kid":                  "<key id of the ML-DSA key>",
  "pq_signature_algorithm":  "ML-DSA-87",
  "pq_signature":            "<base64 ML-DSA signature over the same JCS({hash, signed_by})>"
}
```

## §8.3 Signature (amended)

A conformant producer signs `payload = JCS({ hash: seal.hash, signed_by: seal.signed_by })` under one
of:

1. **`Ed25519`, `ES256`, `ES384` or `ES512`** (RECOMMENDED): asymmetric and publicly verifiable with
   the published key (§8.4). Each is a NOMOS-SPEC-010 suite, and a verifier MUST apply that suite's
   rules. In particular an ECDSA seal is P1363 `r ‖ s`, low-S, over the suite's hash. A DER-encoded
   or high-S ECDSA signature is not a valid seal.
2. **`RS256`**: a caller-supplied RSA key, PKCS#1 v1.5 over SHA-256. Kept for existing seals; new
   producers SHOULD use (1).
3. **`HMAC-SHA256`**: symmetric, for development only, unchanged.

## §8.3a Dual seals (new, normative)

A producer whose sealing key is a dual key (NOMOS-SPEC-007 rev. 1.12.0 §3.0) makes a **dual seal**.
It signs the same `payload` a second time, with the dual key's `ML-DSA-87` half, and adds
`pq_kid`, `pq_signature_algorithm: "ML-DSA-87"` and `pq_signature` to the seal. A dual key's ML-DSA
half used to seal MUST be `ML-DSA-87`.

A verifier that knows the sealing key is dual, through its chain (NOMOS-SPEC-008 rev. 0.10.0 §2) or
as a published dual key (§8.4), MUST verify both signatures. The seal is valid only if both verify;
a missing `pq_signature` makes the seal invalid, not classical. A verifier that knows the key is
classical MUST refuse a seal that carries any of the three fields.

The `seal` object is excluded from the artifact hash (§8.1), so adding the ML-DSA signature changes
no hash and no other signature.

## §8.4 Public key discovery (amended)

An entry at `/.well-known/nomos-signing-keys` is `{ kid, algorithm, public_key_pem }`, where
`algorithm` is the key's classical suite. A dual key's entry adds `pq_kid`, `pq_algorithm`
(`"ML-DSA-87"`) and `pq_public_key_pem`.

A published key that has already sealed as a classical key stays classical (NOMOS-SPEC-007 rev.
1.12.0 §3.0). A publisher moves to dual seals by publishing a new dual key under a new `kid`, and
keeps the old entry so that earlier seals still verify.

## §8.5 Verification (amended)

```
hash_match      = timingSafeEqual( SHA-256(JCS(artifact_without_seal_and_attestations)), seal.hash )
signature_valid = verifySuite(seal.signature_algorithm, publicKey, payload, seal.signature)        // NOMOS-SPEC-010
pq_valid        = key is dual ? verifySuite(seal.pq_signature_algorithm, pqPublicKey, payload, seal.pq_signature)
                              : no pq_* field is present
verified        = hash_match AND signature_valid AND pq_valid
```

## Compatibility

Every existing seal verifies as before. Two kinds of seal change outcome:

- **An `ES256` seal in DER encoding.** The reference verifiers used to accept it, and now refuse it.
  NOMOS-SPEC-010 never allowed it, and no NOMOS producer makes one.
- **An `ES256` seal in P1363 encoding.** The reference verifiers used to reject it, and now accept
  it.

Both were faults in the verifiers, fixed in nomos-spec #57 and the NOMOS platform #306.
