#!/usr/bin/env python3
"""Deterministic generator for the NOMOS-SPEC-008 rev. 0.10.0 vectors: Acts signed by dual keys.

    python3 generate_dual.py pub_lending_v1.nomos > dual-vectors.json

The pinned root is a dual root (NOMOS-SPEC-007 rev. 1.12.0 §4.1): `root_public_key_pem` is
{"public_key_pem", "pq_public_key_pem"}. Keys come from published seeds and timestamps are fixed.
ML-DSA signing is hedged, so each ML-DSA signature is kept in mldsa-signatures-dual.json under its
key id and the SHA-256 of the exact payload, and reused after re-verification: the file is
byte-identical on every run. THESE PRIVATE KEYS ARE PUBLISHED ON PURPOSE; never trust them.
"""
import base64
import copy
import json
import os
import sys

import generate as G
from act_verify import jcs, sha256_hex, cert_payload, testimony_payload, consent_payload, in_force_payload, binding_digest
from nomosprotocol import suites as S

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "mldsa-signatures-dual.json")
fixture = json.load(open(FIXTURE)) if os.path.exists(FIXTURE) else {}
changed = False
used = set()   # labels this run signed; others are dropped from the fixture


def key(label, suite):
    seed = f"nomos-spec-008-rev-0.10.0:{label}".encode()
    if suite == "Ed25519": sk = S.ed25519_key_from_seed(seed)
    elif suite.startswith("ES"): sk = S.ec_key_from_seed(seed, {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[suite])
    else: sk = S.mldsa_key_from_seed(seed, suite)
    pem = S.public_pem(sk)
    return {"sk": sk, "pem": pem, "kid": S.compute_kid(pem), "suite": suite}


def sign_bytes(k, payload: bytes) -> str:
    global changed
    if k["suite"] == "Ed25519": return S.sign_ed25519(k["sk"], payload)
    if k["suite"].startswith("ES"): return S.sign_ecdsa(k["suite"], k["sk"], payload)
    label = f"{k['kid']}:{sha256_hex(payload)}"
    used.add(label)
    sig = fixture.get(label)
    if sig is None or not S.verify(k["suite"], k["pem"], payload, {"signature": sig})[0]:
        sig = S.sign_mldsa(k["sk"], payload); fixture[label] = sig; changed = True
    return sig


def dual(label, suite="Ed25519", pq="ML-DSA-87"):
    c, q = key(label, suite), key(label + "/pq", pq)
    return {**c, "pq": q}


def signed(k, obj, payload_of, alg_field="pq_algorithm", sig_field="pq_signature", kid_field=None):
    """obj gets `signature` from k's classical key and, when k is dual, its ML-DSA signature."""
    payload = jcs(payload_of(obj))
    obj["signature"] = sign_bytes(k, payload)
    if "pq" in k:
        if kid_field: obj[kid_field] = k["pq"]["kid"]
        obj[alg_field] = k["pq"]["suite"]
        obj[sig_field] = sign_bytes(k["pq"], payload)
    return obj


ROOT = dual("root", "ES384")
ISSUER = dual("issuer")
ISSUER_65 = dual("issuer-mldsa65", pq="ML-DSA-65")
WITNESS = dual("witness", "ES256", "ML-DSA-65")
CLASSICAL_WITNESS = key("classical-witness", "Ed25519")
CLASSICAL_ISSUER = key("classical-issuer", "Ed25519")
PASSKEY = key("approver:passkey", "ES256")
APPROVER = dual("approver:senior-a", "Ed25519", "ML-DSA-65")
CLAIMS = "claim:credit_score,dti_ratio,bankruptcy_active,delinquency_severity,days_since_delinquency"


def cert(parent, child, scope=None):
    c = {"parent_kid": parent["kid"], "child_kid": child["kid"], "child_public_key_pem": child["pem"],
         "child_pq_public_key_pem": child["pq"]["pem"] if "pq" in child else None,
         "scope": scope, "issued_at": G.ISS, "expires_at": G.EXP, "algorithm": parent["suite"]}
    return signed(parent, c, cert_payload)


POOL = [cert(ROOT, ISSUER), cert(ROOT, WITNESS, CLAIMS), cert(ROOT, CLASSICAL_WITNESS, CLAIMS),
        cert(ROOT, PASSKEY, "suite:WebAuthn-ES256 consent:SENIOR_APPROVER approver:p-senior-b"),
        cert(ROOT, APPROVER, "consent:SENIOR_APPROVER approver:p-senior-a")]


def sealed(src, issuer, artifact_id):
    a = G.build_artifact(src, artifact_id=artifact_id)
    a.pop("seal")
    h = sha256_hex(jcs(a))
    signed_by = {"name": "Acme Bank Credit Policy (dual-key test vector issuer)", "org_id": "acme-bank", "role": "policy_issuer", "timestamp": G.ISS}
    s = {"status": "sealed", "hash": h, "canonicalization": "JCS", "signature_algorithm": issuer["suite"],
         "kid": issuer["kid"], "signed_by": signed_by}
    a["seal"] = signed(issuer, s, lambda x: {"hash": x["hash"], "signed_by": x["signed_by"]},
                       "pq_signature_algorithm", "pq_signature", "pq_kid")
    return a


def testimony(w, claim, value):
    t = {"claim": claim, "value": value, "about": "APP-1042", "as_of": "2026-10-01T11:30:00.000Z",
         "valid_until": "2026-10-02T11:30:00.000Z", "kid": w["kid"], "algorithm": w["suite"]}
    return signed(w, t, testimony_payload)


def profile(w):
    return [testimony(w, "credit_score", 768), testimony(w, "dti_ratio", 0.22), testimony(w, "bankruptcy_active", False),
            testimony(w, "delinquency_severity", "none")]


def in_force(issuer, art):
    st = {"artifact_id": art["meta"]["artifact_id"], "version": art["meta"]["version"], "seal_hash": art["seal"]["hash"],
          "as_of": "2026-10-01T06:00:00.000Z", "valid_until": "2026-10-02T06:00:00.000Z", "kid": issuer["kid"], "algorithm": issuer["suite"]}
    return signed(issuer, st, in_force_payload)


def flip(sig):
    raw = bytearray(base64.b64decode(sig)); raw[10] ^= 1
    return base64.b64encode(bytes(raw)).decode()


def main():
    src = json.load(open(sys.argv[1]))
    art = sealed(src, ISSUER, "vector-lending-acts-dual")
    art_classical = sealed(src, CLASSICAL_ISSUER, "vector-lending-acts-dual-classical-issuer")
    art_65 = sealed(src, ISSUER_65, "vector-lending-acts-dual-mldsa65")
    unpinned = sealed(src, ISSUER, "vector-lending-acts-dual-unpinned")
    small = {"amount": 4000, "loan_purpose": "education", "has_cosigner": False}
    big = {"amount": 250000, "loan_purpose": "home_improvement", "has_cosigner": False}
    cases = []

    def add(name, a, expected, note):
        cases.append({"name": name, "note": note, "now": G.NOW, "seen_nonces": [], "act": a, "expected": expected})

    def act(n, params, witnessed, artifact, pool=None):
        return G.act(100 + n, params, witnessed, artifact, pool=pool if pool is not None else POOL)

    a1 = act(1, small, profile(WITNESS), art)
    add("dual_act_authorized", a1, {"decision": "AUTHORIZED", "rule": "R0", "commit": True},
        "A dual root (P-384 + ML-DSA-87), a dual issuer that seals with Ed25519 + ML-DSA-87, and a dual witness (P-256 + ML-DSA-65). Every signed part carries both signatures.")
    a = copy.deepcopy(a1); del a["authority"]["artifact"]["seal"]["pq_signature"]
    add("seal_pq_signature_stripped", a, {"decision": "SEAL_INVALID", "reason_code": "dual_signature_required"},
        "The issuer is dual by its certificate, so a seal without its ML-DSA signature is invalid, never classical.")
    a = copy.deepcopy(a1); s = a["authority"]["artifact"]["seal"]; s["pq_signature"] = flip(s["pq_signature"])
    add("seal_pq_signature_forged", a, {"decision": "SEAL_INVALID", "reason_code": "bad_signature"}, "A forged ML-DSA signature fails the seal.")
    a = copy.deepcopy(a1); del a["testimony"][0]["pq_signature"]
    add("testimony_pq_signature_stripped", a, {"decision": "TESTIMONY_INVALID", "reason_code": "dual_signature_required"},
        "The witness is dual by its certificate; its testimony must carry both signatures.")
    a = copy.deepcopy(a1); a["testimony"][0]["pq_signature"] = flip(a["testimony"][0]["pq_signature"])
    add("testimony_pq_signature_forged", a, {"decision": "TESTIMONY_INVALID", "reason_code": "bad_signature"},
        "A forged ML-DSA signature on testimony fails it.")
    add("classical_witness_under_dual_root", act(2, small, profile(CLASSICAL_WITNESS), art),
        {"decision": "AUTHORIZED", "rule": "R0", "commit": True},
        "Testimony keys may be classical under a dual root (NOMOS-SPEC-007 rev. 1.12.0 §3.9).")
    stray = profile(CLASSICAL_WITNESS)
    stray[0].update({"pq_algorithm": "ML-DSA-65", "pq_signature": sign_bytes(WITNESS["pq"], jcs(testimony_payload(stray[0])))})
    add("stray_pq_signature_on_classical_testimony", act(3, small, stray, art),
        {"decision": "TESTIMONY_INVALID", "reason_code": "unexpected_pq_signature"},
        "A classical witness's testimony has one valid form; a stray signature would change the testimony digest.")
    add("classical_issuer_under_dual_root", act(4, small, profile(WITNESS), art_classical, POOL + [cert(ROOT, CLASSICAL_ISSUER)]),
        {"decision": "SEAL_INVALID", "reason_code": "dual_required"},
        "A classical key may not seal under a dual root (rev. 1.12.0 §3.9).")
    add("seal_with_mldsa65", act(5, small, profile(WITNESS), art_65, POOL + [cert(ROOT, ISSUER_65)]),
        {"decision": "SEAL_INVALID", "reason_code": "pq_level"},
        "A dual key that seals must sign with ML-DSA-87 (rev. 0.10.0 §1).")
    a6 = act(6, small, profile(WITNESS), unpinned); a6["authority"]["in_force"] = in_force(ISSUER, unpinned)
    add("dual_in_force_statement_accepted", a6, {"decision": "AUTHORIZED", "rule": "R0", "commit": True, "in_force_source": "statement"},
        "An authority this relying party keeps no record for, with the issuer's dual-signed in-force statement.")
    a7 = copy.deepcopy(a6); del a7["authority"]["in_force"]["pq_signature"]
    add("in_force_pq_signature_stripped", a7, {"decision": "VERSION_UNVERIFIED", "reason_code": "dual_signature_required"},
        "The issuer is dual, so its in-force statement must carry both signatures.")
    a8 = act(8, big, profile(WITNESS), art)
    c = {"binding_digest": binding_digest(a8), "role": "SENIOR_APPROVER", "decision": "approve", "signed_at": "2026-10-01T11:59:30.000Z",
         "kid": PASSKEY["kid"], "algorithm": "WebAuthn-ES256"}
    c.update(S.webauthn_assert(PASSKEY["sk"], jcs(consent_payload(c))))
    d = {"binding_digest": binding_digest(a8), "role": "SENIOR_APPROVER", "decision": "approve", "signed_at": "2026-10-01T11:59:30.000Z",
         "kid": APPROVER["kid"], "algorithm": APPROVER["suite"]}
    d = signed(APPROVER, d, consent_payload)
    a8["consents"] = [c, d]
    add("passkey_and_dual_consents_under_dual_root", a8, {"decision": "AUTHORIZED", "by_consent": True, "consents_valid": 2, "commit": True},
        "R6 needs two senior approvers. One approves by passkey, which stays WebAuthn-ES256 under a dual root (no platform offers "
        "ML-DSA passkeys, rev. 1.12.0 §3.9); the other with a dual key, Ed25519 + ML-DSA-65.")
    a9 = copy.deepcopy(a8); del a9["consents"][1]["pq_signature"]
    add("dual_consent_pq_signature_stripped", a9, {"decision": "CONSENT_INVALID", "reason_code": "dual_signature_required"},
        "The approver's key is dual by its certificate; a consent without its ML-DSA signature is invalid.")

    if changed or set(fixture) != used:
        with open(FIXTURE, "w") as f:
            json.dump({k: fixture[k] for k in sorted(used)}, f, indent=2)
            f.write("\n")
    out = {"_readme": "NOMOS-SPEC-008 rev. 0.10.0 vectors: Acts signed by dual keys. Verify each case's act as for vectors.json; "
                      "root_public_key_pem is a dual root {public_key_pem, pq_public_key_pem} (NOMOS-SPEC-007 rev. 1.12.0 §4.1). "
                      "Keys are derived from published seeds: never use them as trust material.",
           "spec": "NOMOS-SPEC-008 rev. 0.10.0",
           "root_public_key_pem": {"public_key_pem": ROOT["pem"], "pq_public_key_pem": ROOT["pq"]["pem"]},
           "relying_party_id": G.RP, "local_facts": {"is_first_loan": False}, "currency_policy": "record_or_statement",
           "in_force": {x["meta"]["artifact_id"]: x["seal"]["hash"] for x in (art, art_classical, art_65)},
           "cases": cases}
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
