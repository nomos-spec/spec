# NOMOS-SPEC-010 signature suite vectors

Test vectors for [NOMOS-SPEC-010](../spec/NOMOS-SPEC-010.md), and two independent verifiers
that pass them.

```
pip install cryptography                  # 48 or later (RFC 6979 ECDSA; ML-DSA)
python3 generate-0.3.0.py > vectors-0.3.0.json   # byte-identical on every run
python3 check.py vectors-0.3.0.json          # the Python reference
node check.mjs vectors-0.3.0.json            # an independent verifier, Node 24.6+ built-in crypto only
```

| File | What it is |
|---|---|
| `../python/nomosprotocol/suites.py` | The reference verifier, and the signers the generator uses (shared with the SPEC-007 and SPEC-008 references) |
| `generate.py` | Builds `vectors.json` (0.2.0) from published seeds |
| `generate-0.3.0.py` | Builds `vectors-0.3.0.json`: every 0.2.0 case from `generate.py`, and the 0.3.0 cases |
| `mldsa-signatures.json` | The committed ML-DSA signatures the 0.3.0 generator reuses (ML-DSA signing is hedged, so fresh ones would differ each run) |
| `check.py` | Runs the reference verifier against the vectors |
| `check.mjs` | A second verifier, written from the specification text alone, sharing no code with the reference |
| `vectors-0.3.0.json` | 71 cases: all of `vectors.json`, with `key_p384` now `suite_key_mismatch` (a P-384 key is valid in 0.3.0), and ES384, ES512 (low-S, P1363, off-curve and compressed keys), ML-DSA-65 and ML-DSA-87 (hedged signatures, a non-empty context, a malformed hint, truncated keys, ML-DSA-44 and HashML-DSA refused) |
| `vectors.json` | 0.2.0, unchanged. 30 cases: Ed25519 (including the key-validity rule of §3.1), ES256 (including low-S and P1363 encoding), WebAuthn-ES256 (including user verification and challenge binding), canonical keys, and closed-registry rejection |

Each case gives the suite, the public key, the exact payload bytes (`payload_b64`) and the proof,
and expects `{ ok, reason }`. A conformant verifier reproduces `expected` exactly, including the
reason.

Writing the second verifier found a real ambiguity in the first draft: it defined a canonical key
as "re-encode it and compare", and Node re-emits a compressed P-256 point in the same compressed
form while Python re-emits it uncompressed, so the two disagreed on whether the key was valid.
§3.1 now fixes the canonical encodings byte for byte.

The keys are test keys derived from published seeds. Never use them as trust material.
