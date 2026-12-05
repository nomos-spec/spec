# NOMOS-SPEC-010 0.4.0 §6a test vectors (detached signatures, classical or dual)

`vectors.json`: 45 cases. Each case gives the object's `kind`, the `key` the verifier trusts for its
kid (classical, or dual with `pq_algorithm` and `pq_public_key_pem`), the `object` and the result a
verifier must reach (`valid`, `reason`).

| kind | specification |
|---|---|
| `attestation` | NOMOS-SPEC-004 1.5.0 §2.3–§2.4 |
| `query_statement` | NOMOS-SPEC-005 1.7.0 §2.4 (`value` / `pq_value`) |
| `catalogue` | NOMOS-SPEC-013 0.2.0 §2 |
| `exchange_head` | NOMOS-SPEC-013 0.2.0 §3.3 |
| `registrar_head` | NOMOS-SPEC-014 0.5.0 §2.1 |
| `registrar_key_entry` | NOMOS-SPEC-014 0.5.0 §2.2 |

Each kind is checked under an Ed25519 key, an ES384 key and a dual key, and against a stripped
ML-DSA half (`dual_signature_required`), a forged ML-DSA half, a forged classical half beside a valid
ML-DSA half, and an ML-DSA half on an object whose key is classical (`unexpected_pq_signature`).
Further cases: ML-DSA-65, `pq_level`, ES512, `suite_key_mismatch`, and rotations classical→dual,
dual→dual, dual→classical, a stripped half, a swapped new ML-DSA key and a stray half.

```
python3 detached-vectors/check.py      # the Python reference (python/nomosprotocol/detached.py)
node detached-vectors/check.mjs        # an independent checker, Node 24 built-in crypto only
python3 detached-vectors/generate.py   # regenerate; byte-for-byte reproducible (labelled TEST keys)
```

ML-DSA signing is hedged, so each ML-DSA signature is kept in `mldsa-signatures.json` under
`<kid>:<sha256(payload)>` and reused when the generator runs again.
