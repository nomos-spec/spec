# RFC-0002: Dual signatures

**Status:** Accepted, 2026-12-03. Specified by NOMOS-SPEC-007 rev. 1.12.0, NOMOS-SPEC-008 rev. 0.10.0, NOMOS-SPEC-001 amendment 2.7.0, NOMOS-SPEC-006 1.7.0 and NOMOS-SPEC-009 0.4.0
**Proposed:** 2026-12-03
**Authors:** NOMOS Protocol Working Group
**Affects:** NOMOS-SPEC-001 (seals and published keys), NOMOS-SPEC-006 (artifact revocation), NOMOS-SPEC-007 (certificates, roots, key revocation, freshness staples), NOMOS-SPEC-008 (in-force statements, testimony, consents), NOMOS-SPEC-009 (discovery), NOMOS-SPEC-010 0.3.0 (suites)

---

## 1. Purpose

NOMOS keys today are elliptic-curve keys: Ed25519 or P-256. A large quantum computer would break
both. NIST IR 8547 deprecates them after 2030 and disallows them after 2035, and US federal systems
must use post-quantum signatures by the end of 2031 (EO 14412). Some NOMOS objects must stay
trustworthy far longer than that:

- **roots**, pinned by every receiving system, with no expiry;
- **seals**, with no expiry;
- **certificates**;
- **revocations**, which must outlive what they revoke;
- **statements** retained as evidence for later re-verification (NOMOS-SPEC-008 §9).

NOMOS-SPEC-010 0.3.0 registers ML-DSA, the NIST post-quantum standard. This RFC lets a key be
**dual**: an elliptic-curve key and an ML-DSA key held together, so that every object it signs
carries both signatures and is accepted only if both verify. A forger then has to break both kinds
of mathematics. This follows the advice of the Cryptography Incident Review Group (30 Nov 2026):
"hybrids that combine schemes based on different mathematical foundations".

## 2. Invariants this RFC preserves

1. **Fail closed.** A verifier that does not implement this RFC rejects any certificate binding a
   dual key (§4.2) instead of trusting it on one signature.
2. **No downgrade.** Whether an object needs two signatures is decided by the signed certificate
   or pinned root of the key that signed it, never by the object itself. Removing the ML-DSA
   signature from an object makes it invalid, not classical.
3. **Both, never either.** The two signatures are not alternatives. Both MUST verify.
   NOMOS-SPEC-010 §2's rule that a failed signature is never retried under another suite stands.
4. **Keys stay in custody.** Each half is produced by its own key in the holder's custody. No
   composite key is required, because no KMS product offers one.
5. **One canonical form.** Both halves sign the same payload bytes, which are already canonical
   (JCS).

## 3. Dual keys

A **dual key** is a pair:

- a **classical key** under `Ed25519`, `ES256`, `ES384` or `ES512`;
- an **ML-DSA key** under `ML-DSA-65` or `ML-DSA-87`.

The pair is identified by the classical key's key id (`kid`), so every existing reference to a key
(`parent_kid`, `child_kid`, `seal.kid`, statement `kid` fields) keeps its meaning. The ML-DSA key
has its own key id, `pq_kid`, computed by NOMOS-SPEC-010 §3.2.

**A dual key is new from its first signature.** Its classical half MUST be a key that has never
signed anything as a classical-only key. An existing key never becomes dual. If it did, a verifier
that now resolved it as dual would require an ML-DSA signature on everything it signed before, and
every earlier seal and every retained statement would fail re-verification (NOMOS-SPEC-008 §9). A
key holder moves to dual signatures by creating a new dual key under a new `kid`; objects signed by
the old key keep verifying under it.

**Which suites.** The classical half uses `Ed25519`, `ES256`, `ES384` or `ES512`. This RFC adopts
`ES384` and `ES512` as the classical half of a dual key. Whether an object accepts them from a
classical-only key is for that object's own specification.

**ML-DSA level.** The ML-DSA half MUST be `ML-DSA-87` when the dual key is any of:

- a root;
- an intermediate (a key that certifies other keys);
- a key that seals artifacts;
- a key that signs revocations.

Any other dual key MAY use `ML-DSA-65`.

## 4. Roots and certificates (NOMOS-SPEC-007)

### 4.1 Dual roots

A relying party pins a dual root with both public keys:

```jsonc
{ "kid": "…", "public_key_pem": "…", "pq_public_key_pem": "…" }
```

This is the same shape as a NOMOS-SPEC-009 discovery `roots` entry, with one added field. A dual
root's ML-DSA key MUST be `ML-DSA-87`.

An existing classical root cannot become dual, because a root is defined by what relying parties
pin. An institution moving to dual signatures creates a new dual root. Its relying parties pin it
alongside the old root, then remove the old root once no chain they accept still depends on it.

### 4.2 Certificates issued by a dual key

A certificate whose parent is a dual key carries two signatures:

```jsonc
{
  "parent_kid":               "…",
  "child_kid":                "…",
  "child_public_key_pem":     "…",
  "child_pq_public_key_pem":  "…",        // or null: the child is classical only
  "scope":                    "…",
  "issued_at":                "…",
  "expires_at":               "…",
  "algorithm":                "ES384",    // the parent's classical suite
  "signature":                "…",
  "pq_algorithm":             "ML-DSA-87",// the parent's ML-DSA suite
  "pq_signature":             "…"
}
```

Both signatures are over:

```
JCS({ parent_kid, child_kid, child_public_key_pem, child_pq_public_key_pem, scope, issued_at, expires_at })
```

Here `child_pq_public_key_pem` is `null` when the child is classical only. Because that field is
inside the payload, a classical-only child is a fact the parent signed with both keys. Nobody can
add or remove a child's ML-DSA key after the parent signed.

A verifier MUST:

1. Recompute `child_kid` from `child_public_key_pem`, as today.
2. Reject `child_pq_public_key_pem` unless it is a canonical `ML-DSA-65` or `ML-DSA-87` key
   (NOMOS-SPEC-010 §3.1).
3. When the parent is dual, verify `signature` under the parent's classical key and
   `pq_signature` under the parent's ML-DSA key, both over the payload above. A missing or failing
   `pq_signature` rejects the certificate (`dual_signature_required` when absent, otherwise the
   NOMOS-SPEC-010 reason).
4. When the parent is classical only, reject a certificate that carries `pq_signature`, or whose
   `child_pq_public_key_pem` is non-null. A dual key can only be certified by a dual parent, so
   the post-quantum protection of a chain never starts below its root.

Under a dual parent, `child_pq_public_key_pem`, `pq_algorithm` and `pq_signature` MUST be present;
`child_pq_public_key_pem` is either a key or `null`, never absent, because absent and `null` give
different payload bytes.

**Scopes.** A `suite:` term in a certificate's scope (NOMOS-SPEC-007 rev 1.9 §3.6) constrains the
classical half only. The ML-DSA half is governed by §3: its suite is fixed by its key, and its level
by the role of the key.

A certificate under a dual parent is always signed with the extended payload. A verifier that does
not implement this RFC reconstructs the older payload, the classical signature fails, and it
rejects the certificate: invariant 1.

### 4.3 What must be dual under a dual root

Under a dual root, these keys MUST be dual:

- every intermediate;
- every key that seals artifacts or signs in-force statements;
- every key that signs key or artifact revocations.

A verifier MUST reject a chain that certifies one of these as classical only.

Keys that sign short-lived authentication MAY be classical only:

- **Testimony (witness) keys.** Witnesses SHOULD be dual when their statements are retained as
  evidence.
- **Consent keys,** including every `WebAuthn-ES256` passkey. No platform offers ML-DSA passkeys
  today.

NIST IR 8547 §3.1.2 allows authentication to stay on quantum-vulnerable algorithms until a quantum
computer exists. When post-quantum passkeys are available, a WebAuthn ML-DSA suite will be
registered and approvers can move.

### 4.4 Key revocation

Revoking either half revokes the dual key. A revocation statement naming `revoked_kid` matches a
dual key by its `kid` or by its `pq_kid`. A revocation statement or list signed by a dual key
carries both signatures, by §5.

## 5. Objects signed by a dual key

The following objects gain `pq_algorithm` and `pq_signature`, next to their existing `algorithm`
and `signature`:

- a seal (NOMOS-SPEC-001 §8.3), which gains `pq_kid`, `pq_signature_algorithm` and `pq_signature`
  beside its existing `kid`, `signature_algorithm` and `signature`;
- an artifact revocation (NOMOS-SPEC-006);
- a key revocation statement or list, and a freshness staple (NOMOS-SPEC-007);
- an in-force statement, testimony and a non-WebAuthn consent (NOMOS-SPEC-008).

**The payload is unchanged.** Both signatures are over exactly the bytes the object's
specification already defines. A verifier that resolves the signing key to a dual key, through its
chain or as a pinned or published dual key, MUST verify both signatures and reject the object if
either is missing or fails.

**Older verifiers.** A verifier that does not implement this RFC ignores the unknown
`pq_signature` field and checks the classical one. It still reaches a correct verdict about the
classical signature, with classical strength. For chains this cannot arise: such a verifier already
rejected the certificates (§4.2). It can arise only for keys trusted without a chain, which is
§6.

**Digests.** The testimony digest (NOMOS-SPEC-008 §4.3) covers the whole testimony statement,
`pq_signature` included. ML-DSA is designed to be strongly unforgeable (NOMOS-SPEC-010 §4.2), so the
digest is as stable as with low-S ECDSA.

## 6. Platform published keys (NOMOS-SPEC-001 §8.4)

An entry at `/.well-known/nomos-signing-keys` MAY carry `pq_public_key_pem` and `pq_kid`. By §3, a
published key that has already signed as classical-only stays classical-only; a publisher moves to
dual signatures by publishing a new dual key under a new `kid`, and keeps the old key published so
that earlier seals still verify.

A seal made by a published dual key carries both signatures. A verifier that resolved a dual
published key MUST verify both.

A verifier that does not implement this RFC verifies the classical signature only. That is
acceptable for a published key only because the publisher also publishes the ML-DSA key: an
auditor with an upgraded verifier can check both at any time.

## 7. Discovery (NOMOS-SPEC-009)

A relying party advertises:

- the suites it verifies, in a new discovery field `signature_suites`;
- whether it implements this RFC, in `dual_signatures: true`.

An issuer MUST NOT present a dual chain to a relying party that does not advertise
`dual_signatures`. That relying party would reject it, as invariant 1 requires, and the issuer
learns nothing it could not have read from discovery first.

## 8. Rollout order

1. **Verifiers.** `@nomosprotocol/verify` and the Python reference implement NOMOS-SPEC-010 0.3.0
   and this RFC, against new vector files. The pinned 0.2.0 vectors do not change.
2. **Relying parties** upgrade and advertise `dual_signatures` and the new suites.
3. **Institutions** create dual roots (`ML-DSA-87` plus a classical key) and relying parties pin
   them.
4. **Under each dual root,** dual intermediates, sealing keys and revocation signers. New seals
   and statements carry both signatures.
5. **Old classical roots** are retired from pinning once nothing depends on them.

**One trap to avoid.** A NOMOS-SPEC-007 rev 1.9 verifier treats an unknown name in a `suite:`
scope term as a malformed scope and rejects the whole delegation. Issuers MUST NOT name 0.3.0
suites in scopes presented to a relying party that does not advertise them.

## 9. Custody notes (non-normative)

- **AWS KMS signs ML-DSA-44/65/87 in FIPS 140-3 Level 3 HSMs.**
  - Raw messages are limited to 4,096 bytes.
  - Larger payloads use its external-μ mode, which NOMOS-SPEC-010 §6 permits.
  - A certificate whose child is dual carries an `ML-DSA-87` public key of about 3.6 KB in its
    payload. With an Ed25519 child and a short scope the payload is about 4,000 bytes; a P-384 or
    P-521 child or a longer scope takes it past 4,096:
    - The ML-DSA half signs it by external μ.
    - The classical half must be ECDSA, which KMS signs from a digest. Ed25519 in AWS KMS signs
      raw messages only.
- **Google Cloud KMS signs ML-DSA-44/65/87 with the software protection level.** It has no HSM
  protection for post-quantum keys.
- **Azure Key Vault and Managed HSM** offer no ML-DSA keys as of December 2026.
- **On-premises HSMs:**
  - **Thales Luna T7** is FIPS 140-3 validated with ML-DSA (CMVP certificate #5450).
  - **Entrust nShield, Utimaco and Fortanix** ship ML-DSA; validation covering it is pending or
    unconfirmed.
- **Classical half at stronger levels.** Institutions that need P-384 or P-521 (NSA CNSA 1.0,
  for example, requires P-384) use `ES384` or `ES512` as the classical half. AWS KMS and Azure Key
  Vault offer P-384 and P-521. Google Cloud KMS offers P-384 but not P-521.

## 10. Size

| Object | Classical only (Ed25519) | Dual (Ed25519 + ML-DSA-87) |
|---|---|---|
| Certificate binding a dual child | ~0.4 KB | ~10 KB |
| Seal | ~0.2 KB | ~6.5 KB |
| Act with a chain of three dual certificates, two dual statements, one passkey consent (artifact excluded) | ~3 KB | ~45 KB |

These fit NOMOS-SPEC-009's `max_act_bytes` (1 MiB) and the 20-certificate chain cap. A revocation
list of 1,000 dual certificates is about 10 MB. Implementations that cap request or fetch sizes
need to allow for it.

## 11. Decisions at acceptance

1. **NOMOS-SPEC-004 attestations and NOMOS-SPEC-014 registrar heads** keep single signatures in this
   round. They adopt dual signatures in their next revisions.
2. **The platform's own signing key** moves by publishing a new dual key (§6). When to do that is an
   operational decision, taken once relying parties report support; nothing in the specifications
   depends on it.
3. **A WebAuthn ML-DSA suite** (COSE −49 / −50, RFC 9964) will be registered once a FIDO-certified
   authenticator or a major platform ships ML-DSA passkeys. Until then consents by passkey stay
   `WebAuthn-ES256`.
