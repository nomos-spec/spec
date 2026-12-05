# NOMOS-SPEC-007 Revision 1.12.0: Dual Keys

**Status:** Draft (proposed revision)
**Version:** 1.12.0 (revises 1.11.0)
**Extends:** NOMOS-SPEC-001 v2.2.0, NOMOS-SPEC-010 0.3.0
**Implements:** [RFC-0002](../../proposals/RFC-0002-dual-signatures.md) (dual signatures)
**Proposed:** 2026-12-03
**Authors:** Safehaven AI Corp. / NOMOS Protocol Working Group

---

## Abstract

Every key in a chain today is an elliptic-curve key, and a large quantum computer would break every
one of them. Roots, intermediates and the keys that seal and revoke must stay trustworthy for
years. This revision lets a key be **dual**: an elliptic-curve key and an ML-DSA key (NOMOS-SPEC-010
0.3.0 §4.2) held together. Everything a dual key signs carries both signatures, and is accepted
only if both verify, so a forger has to break both kinds of mathematics.

Whether a key is dual is fixed by what the relying party pinned (the root) or by a certificate its
parent signed with both of its own keys. Nothing a presenter adds or removes later can change it: a
missing ML-DSA signature makes an object invalid, never classical.

It also admits `ES384` and `ES512` (ECDSA on P-384 and P-521) wherever `ES256` is admitted.

The rest of rev. 1.11 is unchanged. A chain with no dual key is verified exactly as before.

## Changes at a glance

| Section | Change |
|---|---|
| §3.0 | Dual keys; the key id and the `pq_kid` |
| §3.1 | Certificate suites add `ES384`, `ES512`; certificates by a dual parent carry `child_pq_public_key_pem`, `pq_algorithm`, `pq_signature` |
| §3.2 | The signed payload includes `child_pq_public_key_pem` whenever the certificate carries it |
| §3.3 | Verifying a certificate by a dual parent |
| §3.6 | `suite` terms constrain the classical half only |
| §3.9 | New: what must be dual under a dual root; the ML-DSA level |
| §4.1 | A pinned root may be dual |
| §4.4 | Six new reason codes |
| §5 | Revocation by either key id; staples, statements and lists by a dual key carry both signatures |
| §5.4 | The fingerprint covers `child_pq_public_key_pem` |

## §3.0 Dual keys (new, normative)

A **dual key** is a pair: a **classical key** of a type NOMOS-SPEC-010 registers for `Ed25519`,
`ES256`, `ES384` or `ES512`, and an **ML-DSA key** (`ML-DSA-65` or `ML-DSA-87`). The pair is named by
its classical key's key id, `kid`; every existing reference to a key (`parent_kid`, `child_kid`,
`seal.kid`, a statement's `kid`) means the pair. The ML-DSA key's own key id is its `pq_kid`
(NOMOS-SPEC-010 §3.2).

A **classical key** is a key with no ML-DSA half: every key before this revision.

**A dual key is new from its first signature.** Its classical half MUST be a key that has never
signed as a classical-only key. An existing key never becomes dual: a relying party that resolved
it as dual would then require an ML-DSA signature on everything it had signed before, and every
earlier object would fail re-verification (NOMOS-SPEC-008 §9). A holder moves to dual signatures by
creating a new dual key under a new `kid`.

## §3.1 Certificate fields (amended)

`algorithm` is `Ed25519`, `ES256`, `ES384` or `ES512`: the suite of the parent's classical
signature. A certificate whose parent is a dual key also carries:

| Field | Type | Description |
|---|---|---|
| `child_pq_public_key_pem` | string or `null` | The child's ML-DSA key, canonical (NOMOS-SPEC-010 §3.1), or `null` when the child is a classical key. REQUIRED, and never absent: absent and `null` give different payloads. |
| `pq_algorithm` | string | `ML-DSA-65` or `ML-DSA-87`: the suite of the parent's ML-DSA signature. |
| `pq_signature` | string | The parent's ML-DSA signature over the payload of §3.2, base64. |

A certificate whose parent is a classical key carries none of the three. A presenter cannot attach
an ML-DSA key to a child its parent certified as classical.

## §3.2 Signed payload (amended, normative)

When a certificate carries `child_pq_public_key_pem`, both of its signatures are over

```
JCS({ parent_kid, child_kid, child_public_key_pem, child_pq_public_key_pem, scope, issued_at, expires_at })
```

and otherwise over the payload of rev. 1.9 §3.2, unchanged. `pq_algorithm` and `pq_signature`, like
`algorithm` and `signature`, are not signed.

Because the field is in the payload, whether the child is dual is a fact the parent signed with
both of its keys.

## §3.3 Verifying one certificate (amended, normative)

Before the signature check of rev. 1.9 §3.3, a verifier knows whether the parent is dual: the
pinned root (§4.1), or the certificate that certified the parent.

- **The parent is classical.** If the certificate carries any of `child_pq_public_key_pem`,
  `pq_algorithm` or `pq_signature`, the candidate fails with `ISSUER_NOT_RECOGNIZED` and
  `reason_code: "pq_without_dual_parent"`. Otherwise verification is as in rev. 1.9.
- **The parent is dual.**
  1. If `child_pq_public_key_pem`, `pq_algorithm` or `pq_signature` is absent: `ISSUER_NOT_RECOGNIZED`,
     `dual_signature_required`.
  2. A non-null `child_pq_public_key_pem` MUST be a canonical `ML-DSA-65` or `ML-DSA-87` key
     (NOMOS-SPEC-010 §3.1); otherwise `invalid_key`.
  3. `signature` MUST verify under the parent's classical key with suite `algorithm`, and
     `pq_signature` under the parent's ML-DSA key with suite `pq_algorithm`, both over the payload
     of §3.2. A failure reports the NOMOS-SPEC-010 reason of the half that failed, classical first.
  4. `pq_algorithm` MUST be `ML-DSA-87` (§3.9); otherwise `pq_level`.

A verifier that does not implement this revision reconstructs the rev. 1.9 payload, so a dual
parent's classical signature does not verify for it, and it refuses the certificate. It never
accepts a dual certificate on one signature.

## §3.6 The `suite` dimension (amended)

A `suite` term names classical suites and `WebAuthn-ES256`, and constrains the classical half of a
key's signatures only. The ML-DSA half is governed by §3.9. An issuer MUST NOT name a suite in a
`suite` term that a relying party it presents to does not advertise (NOMOS-SPEC-009 0.4.0): a rev.
1.11 verifier treats an unknown suite name as a malformed scope and refuses the whole delegation.

## §3.9 Dual roots and the ML-DSA level (new, normative)

Under a dual root, these keys MUST be dual:

- every key that certifies another key (every intermediate);
- every key that seals an artifact or signs an in-force statement;
- every key that signs a key revocation statement, a revocation list or a freshness staple.

A certificate whose parent is a classical key below a dual root fails with `ISSUER_NOT_RECOGNIZED`
and `reason_code: "dual_required"`. A classical key that seals, signs an in-force statement or
signs a revocation under a dual root is refused by the specification that verifies the object,
with the same reason.

Keys that sign testimony or consents MAY be classical under a dual root. A passkey
(`WebAuthn-ES256`) is always classical: no platform offers ML-DSA passkeys, and NIST IR 8547 §3.1.2
lets authentication stay on quantum-vulnerable algorithms until a quantum computer exists. A
witness whose statements are retained as evidence SHOULD be dual.

**The ML-DSA level.** When a dual key signs a certificate, a staple, a seal, an in-force statement
or any revocation, its ML-DSA half MUST be `ML-DSA-87`; otherwise `pq_level`. A pinned dual root's
ML-DSA key MUST be `ML-DSA-87`. A dual key that signs only testimony or consents MAY be
`ML-DSA-65`.

## §4.1 The pinned root (amended)

A relying party pins a root as its public key, as before, or as a **dual root**:

```jsonc
{ "public_key_pem": "…", "pq_public_key_pem": "…" }
```

`pq_public_key_pem` MUST be a canonical `ML-DSA-87` key; otherwise `MALFORMED`, `bad_root`. A dual
root's `kid` is its classical key's kid. Revoking either the root's `kid` or its `pq_kid` revokes
the root.

An existing classical root cannot become dual, because a root is what relying parties pin. An
institution moving to dual signatures creates a new dual root; its relying parties pin it next to
the old root, and drop the old root once nothing they accept depends on it.

## §4.4 Outcomes (amended)

Added reason codes:

| Decision | `reason_code` | When |
|---|---|---|
| `ISSUER_NOT_RECOGNIZED` | `dual_signature_required` | A certificate by a dual parent lacks a dual field (§3.3) |
| `ISSUER_NOT_RECOGNIZED` | `pq_without_dual_parent` | A certificate by a classical parent carries a dual field (§3.3) |
| `ISSUER_NOT_RECOGNIZED` | `dual_required` | A classical key certifies under a dual root (§3.9) |
| `ISSUER_NOT_RECOGNIZED` | `pq_level` | A dual parent's ML-DSA half is not `ML-DSA-87` (§3.9) |
| `MALFORMED` | `bad_root` | A dual root's ML-DSA key is not a canonical `ML-DSA-87` key (§4.1) |

Consuming specifications use the same four reason codes for the objects they verify, with
`unexpected_pq_signature` for an object that carries `pq_signature` although its signer resolved to
a classical key: an object has one valid form, and a stray signature would change digests that
cover it (NOMOS-SPEC-008 §4.3).

## §5 Revocation and staples (amended)

**Revocation by either key id.** A key statement whose `revoked_kid` is a dual key's `kid` **or**
its `pq_kid` revokes the dual key. In rev. 1.10 §5.1a rule 2, a certificate `c` matches a key
statement when `c.child_kid = revoked_kid`, or `c.child_pq_public_key_pem` is non-null and its key
id equals `revoked_kid`. At every hop (§5.2) a certificate is revoked when its child's `kid` or
`pq_kid` is a revoked kid.

**Signatures by a dual key.** A staple, a key revocation statement and a revocation list signed by
a dual key carry `pq_algorithm` and `pq_signature` beside `algorithm` and `signature`, both over the
payload rev. 1.10 already defines, and both MUST verify. In rev. 1.10 §5.1a rule 4, "`c`'s signature
verifies under the parent's key" means every signature §3.3 requires of `c`. A statement or staple
that fails any of these is ignored, as rev. 1.10 says of every statement that fails a rule.

## §5.4 Fingerprints (amended)

A certificate's fingerprint is SHA-256 over the payload of §3.2, which includes
`child_pq_public_key_pem` when the certificate carries it. `pq_algorithm` and `pq_signature` are
excluded, as `algorithm` and `signature` are, so rev. 1.11's ordering (ties break on `signature`)
is unchanged.

## Vectors

[`chain-of-trust-vectors/vectors-1.12.json`](../../chain-of-trust-vectors/vectors-1.12.json),
generated by `generate_112.py`: every rev. 1.11 case, unchanged, and the dual cases. Among them:

- a dual chain that resolves;
- a stripped `pq_signature`;
- a forged `pq_signature`;
- an ML-DSA key attached to a classical parent's certificate;
- a classical intermediate under a dual root;
- `ML-DSA-65` where `ML-DSA-87` is required;
- a dual key revoked by its `pq_kid`;
- a classical witness and a passkey approver under a dual root, both accepted.

`vectors-1.11.json` is unchanged.

## Compatibility

Nothing changes for a chain with no dual key. A relying party that pins a dual root MUST implement
this revision; one that does not refuses every certificate a dual parent signs (§3.3), so it fails
closed. An issuer presents dual chains only to relying parties that advertise `dual_signatures`
(NOMOS-SPEC-009 0.4.0).

## Known gaps

- `papers/carried-authority/lean/DualChain.lean` mechanizes §3.2, §3.3, §3.9 for keys that
  certify, the dual root's ML-DSA-87 requirement of §4.1 and the either-half revocation of §5, as
  the reference resolver performs them, over abstract signatures. It proves: a certificate by a dual parent is accepted only if it carries
  `child_pq_public_key_pem` and both its classical and its ML-DSA-87 signature verify over the
  payload that includes it (`dual_acceptance_requires_both`); removing `pq_signature`, or any dual
  field, from such a certificate fails the path with `dual_signature_required` (`no_downgrade`); a
  dual field under a classical parent fails it with `pq_without_dual_parent`, and a classical
  certifier below a dual root with `dual_required`; under a dual root every key that certifies,
  the root included, is dual with an ML-DSA-87 half (`dual_root_all_certifiers_dual87`); no
  child's ML-DSA half on an accepted path is revoked. Every accepted dual path is a valid
  `Chain.lean` path on its classical half, so no amplification, complete revocation and statement
  authority from the root hold of every dual chain; under a classical root acceptance is exactly
  `Chain.lean`'s, for certificates that carry no dual field (`classical_root_conservative`). The
  dual rules for seals, statements, staples and lists (`dualFailure`) are not modelled.
- Composite single-key signatures (RFC 10073) are not used: no KMS offers composite keys, and a
  dual key's halves stay in their holder's custody as two keys.

## Changelog

- **1.12.0** — Dual keys (RFC-0002). `ES384` and `ES512` admitted for certificates, staples and
  revocations.
