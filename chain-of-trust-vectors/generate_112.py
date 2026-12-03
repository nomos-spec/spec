#!/usr/bin/env python3
"""Generate the NOMOS-SPEC-007 rev. 1.12 vectors (dual keys).

    python3 generate_112.py > vectors-1.12.json

Every rev. 1.11 case (from generate_111.py, unchanged; each pins the file's classical root), then
the dual-key cases, each pinning its own root in `root`: a PEM for a classical root, or
{"public_key_pem", "pq_public_key_pem"} for a dual root (rev. 1.12 §4.1).

Keys come from published seeds; ECDSA uses RFC 6979 nonces. ML-DSA signing is hedged (FIPS 204
§3.4), so each ML-DSA signature is kept in mldsa-signatures-1.12.json under its key id and the
SHA-256 of the exact payload, and reused after re-verification: the file is byte-identical on
every run, and a changed payload gets a fresh signature. Every `expected` value is written by hand
from the specification text. The keys are test keys: never use them as trust material.
"""
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python"))
from nomosprotocol import suites as S  # noqa: E402
from nomosprotocol.chain import cert_payload, revocation_payload, revocation_list_payload  # noqa: E402
from nomosprotocol.jcs import jcs, sha256_hex  # noqa: E402

ISS, EXP = "2026-01-01T00:00:00.000Z", "2030-01-01T00:00:00.000Z"
FIXTURE = os.path.join(HERE, "mldsa-signatures-1.12.json")
fixture = json.load(open(FIXTURE)) if os.path.exists(FIXTURE) else {}
changed = False
used = set()   # labels this run signed; others are dropped from the fixture


class Key:
    """A classical key (Ed25519, ES256, ES384, ES512) or an ML-DSA key, from a published seed."""
    def __init__(self, label, suite):
        seed = f"nomos-spec-007-rev-1.12:{label}".encode()
        self.suite = suite
        if suite == "Ed25519": self.priv = S.ed25519_key_from_seed(seed)
        elif suite in ("ES256", "ES384", "ES512"): self.priv = S.ec_key_from_seed(seed, {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[suite])
        else: self.priv = S.mldsa_key_from_seed(seed, suite)
        self.pem = S.public_pem(self.priv)
        self.kid = S.compute_kid(self.pem)

    def sign(self, payload: bytes) -> str:
        global changed
        if self.suite == "Ed25519": return S.sign_ed25519(self.priv, payload)
        if self.suite.startswith("ES"): return S.sign_ecdsa(self.suite, self.priv, payload)
        label = f"{self.kid}:{sha256_hex(payload)}"
        used.add(label)
        sig = fixture.get(label)
        if sig is None or not S.verify(self.suite, self.pem, payload, {"signature": sig})[0]:
            sig = S.sign_mldsa(self.priv, payload); fixture[label] = sig; changed = True
        return sig


class Dual:
    """A dual key (§3.0): a classical key named by its kid, and an ML-DSA key."""
    def __init__(self, label, suite="Ed25519", pq="ML-DSA-87"):
        self.c, self.q = Key(label, suite), Key(label + "/pq", pq)
        self.kid, self.pem, self.suite = self.c.kid, self.c.pem, self.c.suite

    @property
    def pin(self): return {"public_key_pem": self.c.pem, "pq_public_key_pem": self.q.pem}


def cert(parent, child, scope=None):
    """A certificate. A dual parent states the child's ML-DSA key (or null) and signs with both."""
    c = {"parent_kid": parent.kid, "child_kid": child.kid, "child_public_key_pem": child.pem}
    if isinstance(parent, Dual): c["child_pq_public_key_pem"] = child.q.pem if isinstance(child, Dual) else None
    if scope: c["scope"] = scope
    c.update({"issued_at": ISS, "expires_at": EXP, "algorithm": parent.suite})
    payload = jcs(cert_payload(c))
    c["signature"] = (parent.c if isinstance(parent, Dual) else parent).sign(payload)
    if isinstance(parent, Dual): c.update({"pq_algorithm": parent.q.suite, "pq_signature": parent.q.sign(payload)})
    return c


def seal(signer, label, scope_meta=None):
    art = {"meta": {"artifact_id": f"rev112-{label}", "version": "1.0.0", **(scope_meta or {})}, "logic": {"decisions": []}}
    h = sha256_hex(jcs(art))
    signed_by = f"vectors-1.12:{label}"
    payload = jcs({"hash": h, "signed_by": signed_by})
    s = {"status": "sealed", "hash": h, "canonicalization": "JCS", "signature_algorithm": signer.suite,
         "kid": signer.kid, "signed_by": signed_by, "signature": (signer.c if isinstance(signer, Dual) else signer).sign(payload)}
    if isinstance(signer, Dual):
        s.update({"pq_kid": signer.q.kid, "pq_signature_algorithm": signer.q.suite, "pq_signature": signer.q.sign(payload)})
    art["seal"] = s
    return art


def flip(sig: str) -> str:
    raw = bytearray(base64.b64decode(sig)); raw[10] ^= 1
    return base64.b64encode(bytes(raw)).decode()


def orders(n):
    base = list(range(n))
    out = [base, base[::-1]] + [base[i:] + base[:i] for i in range(1, n)]
    uniq = []
    for o in out:
        if o not in uniq: uniq.append(o)
    return uniq


base = json.loads(subprocess.run([sys.executable, os.path.join(HERE, "generate_111.py")], check=True, capture_output=True, text=True).stdout)
cases = base["cases"]


def artifact_case(name, root, art, certs, expected, why, **extra):
    cases.append({"name": name, "purpose": "artifact", "root": root, "artifact": art, "key_certs": certs,
                  "orders": orders(len(certs)), "expected": expected, "why": why, **extra})


def statement_case(name, root, kind, sname, signer_kid, suite, meta, certs, expected, why):
    cases.append({"name": name, "purpose": "statement", "root": root,
                  "statement": {"kind": kind, "name": sname, "kid": signer_kid, "suite": suite, "authority_meta": meta},
                  "key_certs": certs, "orders": orders(len(certs)), "expected": expected, "why": why})


ROOT = Dual("root", "ES384")               # a dual root: P-384 + ML-DSA-87
INT = Dual("intermediate")                 # Ed25519 + ML-DSA-87
SEALER = Dual("sealer")
SEALER_ES = Dual("sealer-es512", "ES512")
INT_65 = Dual("intermediate-65", pq="ML-DSA-65")
CLASSICAL_INT = Key("classical-intermediate", "Ed25519")
CLASSICAL_SEALER = Key("classical-sealer", "Ed25519")
WITNESS = Key("witness", "ES256")
CLASSICAL_ROOT = Key("classical-root", "Ed25519")
ROOT_65 = Dual("root-65", pq="ML-DSA-65")
LENDING = {"industry": "financial/lending"}
SCOPE = "industry:financial/lending"

good = [cert(ROOT, INT, SCOPE), cert(INT, SEALER)]
art = seal(SEALER, "dual", LENDING)
path = [ROOT.kid, INT.kid, SEALER.kid]
artifact_case("dual_chain_resolves", ROOT.pin, art, good,
              {"decision": "ALLOWED", "path": path, "effective_scope": SCOPE},
              "A dual root (P-384 + ML-DSA-87) certifies a dual intermediate, which certifies a dual sealing key; every "
              "certificate and the seal carry both signatures (rev. 1.12 §3.3, NOMOS-SPEC-001 amendment 2.7.0 §8.3a).")
artifact_case("dual_es512_sealer_resolves", ROOT.pin, seal(SEALER_ES, "dual-es512", LENDING),
              [cert(ROOT, INT, SCOPE), cert(INT, SEALER_ES)],
              {"decision": "ALLOWED", "path": [ROOT.kid, INT.kid, SEALER_ES.kid], "effective_scope": SCOPE},
              "A dual key's classical half may be P-521 (ES512).")

stripped = copy.deepcopy(art); del stripped["seal"]["pq_signature"]
artifact_case("dual_seal_pq_signature_stripped", ROOT.pin, stripped, good,
              {"decision": "SEAL_INVALID", "reason_code": "dual_signature_required"},
              "The sealing key is dual by its certificate, so a seal without its ML-DSA signature is invalid, never classical.")
forged = copy.deepcopy(art); forged["seal"]["pq_signature"] = flip(forged["seal"]["pq_signature"])
artifact_case("dual_seal_pq_signature_forged", ROOT.pin, forged, good,
              {"decision": "SEAL_INVALID", "reason_code": "bad_signature"},
              "A genuine classical signature does not carry a forged ML-DSA one.")
no_pq_kid = copy.deepcopy(art); no_pq_kid["seal"]["pq_kid"] = SEALER.kid
artifact_case("dual_seal_wrong_pq_kid", ROOT.pin, no_pq_kid, good,
              {"decision": "SEAL_INVALID", "reason_code": "kid_mismatch"},
              "The seal's pq_kid must be the sealing key's ML-DSA key id (NOMOS-SPEC-008 rev. 0.10.0 §2).")

c_stripped = copy.deepcopy(good); del c_stripped[1]["pq_signature"]
artifact_case("dual_certificate_pq_signature_stripped", ROOT.pin, art, c_stripped,
              {"decision": "ISSUER_NOT_RECOGNIZED", "reason_code": "dual_signature_required"},
              "The intermediate is dual by the root's certificate, so a certificate it signs must carry both signatures (§3.3).")
c_forged = copy.deepcopy(good); c_forged[1]["pq_signature"] = flip(c_forged[1]["pq_signature"])
artifact_case("dual_certificate_pq_signature_forged", ROOT.pin, art, c_forged,
              {"decision": "ISSUER_NOT_RECOGNIZED", "reason_code": "bad_signature"},
              "A forged ML-DSA signature on a certificate fails it.")
c_nulled = copy.deepcopy(good); c_nulled[1]["child_pq_public_key_pem"] = None
artifact_case("dual_child_made_classical_after_signing", ROOT.pin, art, c_nulled,
              {"decision": "ISSUER_NOT_RECOGNIZED", "reason_code": "bad_signature"},
              "child_pq_public_key_pem is in the signed payload (§3.2): changing it, here to null, breaks both signatures.")

passed_off = {**cert(CLASSICAL_INT, SEALER), "child_pq_public_key_pem": SEALER.q.pem, "pq_algorithm": "ML-DSA-87",
              "pq_signature": SEALER.q.sign(b"not the certificate payload")}
artifact_case("classical_intermediate_under_dual_root", ROOT.pin, art,
              [cert(ROOT, CLASSICAL_INT, SCOPE), passed_off],
              {"decision": "ISSUER_NOT_RECOGNIZED", "reason_code": "pq_without_dual_parent"},
              "The root certified the intermediate as classical (child_pq_public_key_pem null). A classical parent cannot "
              "certify a dual key (§3.3): the sealer's certificate carries dual fields its parent cannot have signed.")
artifact_case("classical_intermediate_certifies_classical_under_dual_root", ROOT.pin, seal(CLASSICAL_SEALER, "classical-under-classical", LENDING),
              [cert(ROOT, CLASSICAL_INT, SCOPE), cert(CLASSICAL_INT, CLASSICAL_SEALER)],
              {"decision": "ISSUER_NOT_RECOGNIZED", "reason_code": "dual_required"},
              "Under a dual root every key that certifies must be dual (§3.9).")
artifact_case("classical_sealer_under_dual_root", ROOT.pin, seal(CLASSICAL_SEALER, "classical-sealer", LENDING),
              [cert(ROOT, CLASSICAL_SEALER, SCOPE)],
              {"decision": "SEAL_INVALID", "reason_code": "dual_required"},
              "The chain resolves (the root may certify a classical key), but a classical key may not seal under a dual root (§3.9).")
artifact_case("mldsa65_intermediate_signs_certificate", ROOT.pin, seal(SEALER, "under-65", LENDING),
              [cert(ROOT, INT_65, SCOPE), cert(INT_65, SEALER)],
              {"decision": "ISSUER_NOT_RECOGNIZED", "reason_code": "pq_level"},
              "A dual key that certifies must sign with ML-DSA-87 (§3.9).")

stray = seal(CLASSICAL_SEALER, "stray", LENDING)
stray["seal"].update({"pq_kid": SEALER.q.kid, "pq_signature_algorithm": "ML-DSA-87",
                      "pq_signature": SEALER.q.sign(jcs({"hash": stray["seal"]["hash"], "signed_by": stray["seal"]["signed_by"]}))})
artifact_case("stray_pq_signature_on_classical_seal", CLASSICAL_ROOT.pem, stray,
              [cert(CLASSICAL_ROOT, CLASSICAL_SEALER, SCOPE)],
              {"decision": "SEAL_INVALID", "reason_code": "unexpected_pq_signature"},
              "The sealing key is classical, so the seal has one valid form, without ML-DSA fields (rev. 1.12 §4.4).")
attached = cert(CLASSICAL_ROOT, CLASSICAL_SEALER, SCOPE)
attached = {**attached, "child_pq_public_key_pem": SEALER.q.pem, "pq_algorithm": "ML-DSA-87", "pq_signature": SEALER.q.sign(b"anything")}
artifact_case("pq_fields_under_classical_parent", CLASSICAL_ROOT.pem, seal(CLASSICAL_SEALER, "attached", LENDING), [attached],
              {"decision": "ISSUER_NOT_RECOGNIZED", "reason_code": "pq_without_dual_parent"},
              "A classical parent cannot certify a dual key; a presenter cannot attach one (§3.3).")
artifact_case("dual_root_pinned_as_classical", ROOT.pem, art, good,
              {"decision": "ISSUER_NOT_RECOGNIZED", "reason_code": "pq_without_dual_parent"},
              "A relying party that pins only the classical half of a dual root sees certificates its classical root "
              "cannot have signed alone: it fails closed (§3.3, Compatibility).")
artifact_case("dual_root_with_mldsa65", ROOT_65.pin, seal(SEALER, "root-65", LENDING), [cert(ROOT_65, SEALER, SCOPE)],
              {"decision": "MALFORMED", "reason_code": "bad_root"},
              "A dual root's ML-DSA key must be ML-DSA-87 (§4.1).")
artifact_case("dual_key_revoked_by_pq_kid", ROOT.pin, art, good,
              {"decision": "KEY_REVOKED", "revoked_kid": SEALER.q.kid},
              "Revoking either half revokes the dual key (§5).", revoked_kids=[SEALER.q.kid])
artifact_case("dual_root_revoked_by_pq_kid", ROOT.pin, art, good,
              {"decision": "KEY_REVOKED", "revoked_kid": ROOT.q.kid},
              "The root's ML-DSA key id revokes the root (§4.1).", revoked_kids=[ROOT.q.kid])

statement_case("classical_witness_under_dual_root", ROOT.pin, "claim", "credit_score", WITNESS.kid, "ES256", LENDING,
               [cert(ROOT, WITNESS, "claim:credit_score")],
               {"decision": "RESOLVED", "path": [ROOT.kid, WITNESS.kid], "effective_scope": "claim:credit_score"},
               "Testimony keys may be classical under a dual root (§3.9).")

# revocation lists under a dual root (§5)
def statement(parent, revoked_kid, reason, *, drop_pq=False):
    st = {"revoked_kid": revoked_kid, "reason": reason, "issued_at": ISS}
    payload = jcs(revocation_payload(st))
    out = {**st, "kid": parent.kid, "algorithm": parent.suite, "signature": parent.c.sign(payload)}
    if not drop_pq: out.update({"pq_algorithm": parent.q.suite, "pq_signature": parent.q.sign(payload)})
    return out


def rlist(signer, statements):
    lst = {"generated_at": ISS, "kid": signer.kid, "algorithm": signer.suite, "statements": statements}
    payload = jcs(revocation_list_payload(lst))
    lst.update({"signature": signer.c.sign(payload), "pq_algorithm": signer.q.suite, "pq_signature": signer.q.sign(payload)})
    return lst


def list_case(name, lst, certs, expected, why):
    cases.append({"name": name, "purpose": "revocation_list", "root": ROOT.pin, "revocation_list": lst,
                  "key_certs": certs, "orders": orders(len(certs)), "expected": expected, "why": why})


list_case("revocation_by_pq_kid_counts", rlist(ROOT, [statement(ROOT, INT.q.kid, "ML-DSA key retired")]), good,
          {"decision": "OK", "revoked_kid": INT.q.kid},
          "The root revokes the intermediate by its ML-DSA key id; the statement and the list carry both signatures (§5).")
list_case("revocation_without_pq_signature_is_ignored", rlist(ROOT, [statement(ROOT, INT.kid, "missing half", drop_pq=True)]), good,
          {"decision": "OK", "reason_code": "dual_signature_required"},
          "A dual parent's revocation statement without its ML-DSA signature does not count (§5).")

if changed or set(fixture) != used:
    with open(FIXTURE, "w") as f:
        json.dump({k: fixture[k] for k in sorted(used)}, f, indent=2)
        f.write("\n")

out = {**base,
       "_readme": base["_readme"].replace("rev. 1.11 vectors", "rev. 1.12 vectors") +
       " Rev. 1.12: a case may pin its own `root`, a PEM or a dual root {public_key_pem, pq_public_key_pem}; purpose "
       "'revocation_list' verifies `revocation_list` and reports its decision, the revoked kids (comma-joined) as "
       "revoked_kid, and the reasons statements were ignored (comma-joined) as reason_code.",
       "spec": "NOMOS-SPEC-007 rev. 1.12.0",
       "cases": cases}
json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
sys.stdout.write("\n")
