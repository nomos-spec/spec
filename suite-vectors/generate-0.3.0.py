#!/usr/bin/env python3
"""Generate the NOMOS-SPEC-010 0.3.0 test vectors.

    python3 generate-0.3.0.py > vectors-0.3.0.json

The file holds every 0.2.0 case (from generate.py, unchanged except `key_p384`, whose expected
result 0.3.0 changes) and the cases for ES384, ES512, ML-DSA-65 and ML-DSA-87.

Keys come from published seeds and ECDSA signatures use RFC 6979 nonces. ML-DSA signing is hedged
(FIPS 204 §3.4), so ML-DSA signatures are generated once and kept in mldsa-signatures.json; this
script reuses each one after checking it still verifies, so the output is byte-identical on every
run. Delete an entry to replace it. The keys are test keys: never use them as trust material.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python"))
from nomosprotocol import suites as S  # noqa: E402
from nomosprotocol.jcs import jcs  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

FIXTURE = os.path.join(HERE, "mldsa-signatures.json")


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def pem_of_der(der: bytes) -> str:
    body = b64(der)
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\n-----END PUBLIC KEY-----\n"


def der_of_pem(pem: str) -> bytes:
    return base64.b64decode("".join(pem.strip().splitlines()[1:-1]))


def flip_last_bit(sig_b64: str) -> str:
    raw = bytearray(base64.b64decode(sig_b64))
    raw[-1] ^= 0x01
    return b64(bytes(raw))


# The 0.2.0 cases, exactly as generate.py produces them.
base = json.loads(subprocess.run([sys.executable, os.path.join(HERE, "generate.py")],
                                 check=True, capture_output=True, text=True).stdout)
cases = base["cases"]
for c in cases:
    if c["name"] == "key_p384":
        c["expected"] = {"ok": False, "reason": "suite_key_mismatch"}
        c["why"] = ("0.3.0: a P-384 key is now a valid key (§3.1), and ES256 does not belong to it (§3.3). "
                    "Under 0.2.0 this case expected invalid_key.")

PAYLOAD_OBJ = {"claim": "budget_remaining", "value": 4200, "about": "DEPT-17",
               "as_of": "2026-11-02T09:00:00.000Z", "valid_until": "2026-11-03T09:00:00.000Z", "kid": "test"}
PAYLOAD = jcs(PAYLOAD_OBJ)
OTHER = jcs({**PAYLOAD_OBJ, "value": 99999})


def add(name, suite, pem, payload, proof, expected_ok, reason=None, why=""):
    cases.append({"name": name, "suite": suite, "public_key_pem": pem, "payload_b64": b64(payload),
                  "proof": proof, "expected": {"ok": expected_ok, "reason": reason}, "why": why})


# ── ES384 and ES512 (§4.1) ───────────────────────────────────────────────────────────────────
P384 = S.ec_key_from_seed(b"nomos-spec-010:p384", "P-384")
P521 = S.ec_key_from_seed(b"nomos-spec-010:p521", "P-521")
P384_PEM, P521_PEM = S.public_pem(P384), S.public_pem(P521)
ED_PEM = S.public_pem(S.ed25519_key_from_seed(b"nomos-spec-010:ed25519"))

for suite, key, pem, other_pem, coord in (("ES384", P384, P384_PEM, P521_PEM, 48), ("ES512", P521, P521_PEM, P384_PEM, 66)):
    lo = suite.lower()
    sig = S.sign_ecdsa(suite, key, PAYLOAD)
    add(f"{lo}_valid", suite, pem, PAYLOAD, {"signature": sig}, True)
    add(f"{lo}_high_s", suite, pem, PAYLOAD, {"signature": S.sign_ecdsa(suite, key, PAYLOAD, low_s=False)}, False, "high_s",
        "The same signature with s replaced by n - s: a second encoding (§4.1).")
    add(f"{lo}_short", suite, pem, PAYLOAD, {"signature": b64(base64.b64decode(sig)[:-1])}, False, "bad_encoding")
    add(f"{lo}_r_zero", suite, pem, PAYLOAD, {"signature": b64(bytes(coord) + base64.b64decode(sig)[coord:])}, False, "bad_encoding")
    add(f"{lo}_other_payload", suite, pem, OTHER, {"signature": sig}, False, "bad_signature")
    add(f"{lo}_tampered", suite, pem, PAYLOAD, {"signature": flip_last_bit(sig)}, False, "bad_signature")
    add(f"{lo}_on_other_curve", suite, other_pem, PAYLOAD, {"signature": sig}, False, "suite_key_mismatch",
        "The key decides its suite (§3.3).")
    add(f"{lo}_on_ed25519_key", suite, ED_PEM, PAYLOAD, {"signature": sig}, False, "suite_key_mismatch")

prefix384 = bytes.fromhex("3076301006072a8648ce3d020106052b8104002203620004")
add("key_p384_point_off_curve", "ES384", pem_of_der(prefix384 + (1).to_bytes(48, "big") * 2), PAYLOAD,
    {"signature": S.sign_ecdsa("ES384", P384, PAYLOAD)}, False, "invalid_key", "Canonical bytes, but the point is not on the curve.")
prefix521 = bytes.fromhex("30819b301006072a8648ce3d020106052b810400230381860004")
add("key_p521_point_off_curve", "ES512", pem_of_der(prefix521 + (1).to_bytes(66, "big") * 2), PAYLOAD,
    {"signature": S.sign_ecdsa("ES512", P521, PAYLOAD)}, False, "invalid_key", "Canonical bytes, but the point is not on the curve.")
add("key_p384_compressed_point", "ES384",
    pem_of_der(bytes.fromhex("3046301006072a8648ce3d020106052b81040022033200")
               + P384.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)),
    PAYLOAD, {"signature": S.sign_ecdsa("ES384", P384, PAYLOAD)}, False, "invalid_key",
    "A compressed point is a second encoding of the key (§3.1).")

# ── ML-DSA-65 and ML-DSA-87 (§4.2) ──────────────────────────────────────────────────────────
fixture = json.load(open(FIXTURE)) if os.path.exists(FIXTURE) else {}
changed = False


def mldsa_sig(label: str, key, payload: bytes, ctx: bytes = b"") -> str:
    """A committed signature if it still verifies; otherwise a fresh one, recorded."""
    global changed
    sig = fixture.get(label)
    if sig is not None:
        try:
            key.public_key().verify(base64.b64decode(sig), payload, ctx) if ctx else key.public_key().verify(base64.b64decode(sig), payload)
            return sig
        except Exception:
            pass
    sig = b64(key.sign(payload, ctx) if ctx else key.sign(payload))
    fixture[label] = sig
    changed = True
    return sig


OMEGA_K = {"ML-DSA-65": (55, 6), "ML-DSA-87": (75, 8)}
MLKEYS = {}
for suite in ("ML-DSA-65", "ML-DSA-87"):
    key = S.mldsa_key_from_seed(f"nomos-spec-010:{suite.lower()}".encode(), suite)
    MLKEYS[suite] = key
    pem = S.public_pem(key)
    lo = suite.lower().replace("-", "")
    sig = mldsa_sig(f"{suite}/payload/1", key, PAYLOAD)
    add(f"{lo}_valid", suite, pem, PAYLOAD, {"signature": sig}, True)
    add(f"{lo}_valid_second_hedged_signature", suite, pem, PAYLOAD, {"signature": mldsa_sig(f"{suite}/payload/2", key, PAYLOAD)}, True,
        why="Hedged signing gives a different signature each time; every one verifies (§4.2).")
    add(f"{lo}_other_payload", suite, pem, OTHER, {"signature": sig}, False, "bad_signature")
    add(f"{lo}_tampered", suite, pem, PAYLOAD, {"signature": flip_last_bit(sig)}, False, "bad_signature")
    add(f"{lo}_short", suite, pem, PAYLOAD, {"signature": b64(base64.b64decode(sig)[:-1])}, False, "bad_encoding")
    add(f"{lo}_with_context", suite, pem, PAYLOAD, {"signature": mldsa_sig(f"{suite}/payload/ctx", key, PAYLOAD, b"nomos")}, False,
        "bad_signature", "Signed with a non-empty context string; NOMOS signatures use the empty context (§4.2).")
    omega, k = OMEGA_K[suite]
    raw = bytearray(base64.b64decode(sig))
    raw[-1] = omega + 1  # the last hint count exceeds omega: FIPS 204 HintBitUnpack fails
    add(f"{lo}_malformed_hint", suite, pem, PAYLOAD, {"signature": b64(bytes(raw))}, False, "bad_signature",
        "A hint encoding sigDecode rejects does not verify (§4.2).")
    add(f"{lo}_on_ed25519_key", suite, ED_PEM, PAYLOAD, {"signature": sig}, False, "suite_key_mismatch")

add("mldsa65_signature_as_mldsa87", "ML-DSA-87", S.public_pem(MLKEYS["ML-DSA-87"]), PAYLOAD,
    {"signature": mldsa_sig("ML-DSA-65/payload/1", MLKEYS["ML-DSA-65"], PAYLOAD)}, False, "bad_encoding",
    "An ML-DSA-65 signature is 3,309 bytes; ML-DSA-87 needs 4,627.")
add("suite_mldsa87_on_mldsa65_key", "ML-DSA-87", S.public_pem(MLKEYS["ML-DSA-65"]), PAYLOAD,
    {"signature": mldsa_sig("ML-DSA-87/payload/1", MLKEYS["ML-DSA-87"], PAYLOAD)}, False, "suite_key_mismatch")
add("suite_es256_on_mldsa65_key", "ES256", S.public_pem(MLKEYS["ML-DSA-65"]), PAYLOAD,
    {"signature": mldsa_sig("ML-DSA-65/payload/1", MLKEYS["ML-DSA-65"], PAYLOAD)}, False, "suite_key_mismatch")

k44 = mldsa.MLDSA44PrivateKey.from_seed_bytes(hashlib.sha256(b"nomos-spec-010:ml-dsa-44").digest())
add("key_mldsa44_not_registered", "ML-DSA-65", S.public_pem(k44), PAYLOAD,
    {"signature": mldsa_sig("ML-DSA-65/payload/1", MLKEYS["ML-DSA-65"], PAYLOAD)}, False, "invalid_key",
    "ML-DSA-44 is not a NOMOS key type (§2).")
der65 = der_of_pem(S.public_pem(MLKEYS["ML-DSA-65"]))
add("key_mldsa65_truncated", "ML-DSA-65", pem_of_der(der65[:-1]), PAYLOAD,
    {"signature": mldsa_sig("ML-DSA-65/payload/1", MLKEYS["ML-DSA-65"], PAYLOAD)}, False, "invalid_key",
    "Not exactly the canonical SPKI of §3.1.")
add("suite_hashmldsa_unknown", "HashML-DSA-65", S.public_pem(MLKEYS["ML-DSA-65"]), PAYLOAD,
    {"signature": mldsa_sig("ML-DSA-65/payload/1", MLKEYS["ML-DSA-65"], PAYLOAD)}, False, "unknown_suite",
    "Pre-hash ML-DSA is not a NOMOS suite (§4.2).")

if changed:
    with open(FIXTURE, "w") as f:
        json.dump(dict(sorted(fixture.items())), f, indent=2)
        f.write("\n")

out = {
    "_readme": "NOMOS-SPEC-010 0.3.0 signature suite vectors: every 0.2.0 case (key_p384 with its 0.3.0 result) and the "
               "ES384, ES512, ML-DSA-65 and ML-DSA-87 cases. For each case, decode payload_b64 to the exact payload "
               "bytes and call verify(suite, public_key_pem, payload, proof). The result must equal expected. "
               "Keys are derived from published seeds: never use them as trust material.",
    "spec": "NOMOS-SPEC-010 0.3.0",
    "cases": cases,
}
json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
sys.stdout.write("\n")
