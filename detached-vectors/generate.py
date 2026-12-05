"""NOMOS-SPEC-010 0.4.0 §6a vectors: detached signatures, classical or dual, on every object that
adopts the rule (SPEC-004 attestations, SPEC-005 query statements, SPEC-013 catalogue and log head,
SPEC-014 registrar heads and key entries).

Keys are labelled TEST keys from published seeds. ML-DSA signing is hedged (two runs give different,
equally valid signatures), so each ML-DSA signature is kept in mldsa-signatures.json under
`<kid>:<sha256(payload)>` and reused, which makes the output byte-for-byte reproducible.

    python3 detached-vectors/generate.py      # writes vectors.json (and the fixture, pruned)
"""
import base64, copy, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python"))
from nomosprotocol import suites as S  # noqa: E402
from nomosprotocol.detached import (attestation_payload, catalogue_payload, head_payload,  # noqa: E402
                                     key_entry_payload, verify_object)
from nomosprotocol.jcs import jcs, sha256_hex  # noqa: E402

FIXTURE = os.path.join(HERE, "mldsa-signatures.json")
fixture = json.load(open(FIXTURE)) if os.path.exists(FIXTURE) else {}
used = {}


class Classical:
    def __init__(self, label, suite):
        seed = f"NOMOS TEST detached {label}".encode()
        self.suite = suite
        if suite == "Ed25519":
            self.sk = S.ed25519_key_from_seed(seed)
        else:
            self.sk = S.ec_key_from_seed(seed, {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[suite])
        self.pem = S.public_pem(self.sk)
        self.kid = S.compute_kid(self.pem)

    def sign(self, payload: bytes) -> str:
        return S.sign_ed25519(self.sk, payload) if self.suite == "Ed25519" else S.sign_ecdsa(self.suite, self.sk, payload)


class MlDsa:
    def __init__(self, label, suite):
        self.suite = suite
        self.sk = S.mldsa_key_from_seed(f"NOMOS TEST detached {label}".encode(), suite)
        self.pem = S.public_pem(self.sk)
        self.kid = S.compute_kid(self.pem)

    def sign(self, payload: bytes) -> str:
        k = f"{self.kid}:{sha256_hex(payload)}"
        if k not in fixture:
            fixture[k] = S.sign_mldsa(self.sk, payload)
        used[k] = fixture[k]
        return fixture[k]


class Key:
    """A classical key, or a dual key (classical + ML-DSA, named by the classical kid)."""
    def __init__(self, label, suite="Ed25519", pq=None):
        self.c = Classical(label, suite)
        self.q = MlDsa(label + " pq", pq) if pq else None
        self.kid = self.c.kid

    def trusted(self):
        k = {"kid": self.kid, "public_key_pem": self.c.pem}
        if self.q:
            k.update(pq_algorithm=self.q.suite, pq_public_key_pem=self.q.pem)
        return k

    def sign_into(self, obj, payload, sig="signature", pq_sig="pq_signature", kid=True):
        obj["algorithm"] = self.c.suite
        if kid:
            obj["kid"] = self.kid
        obj[sig] = self.c.sign(payload)
        if self.q:
            obj["pq_algorithm"] = self.q.suite
            obj[pq_sig] = self.q.sign(payload)
        return obj


ED = Key("ed25519")
P384 = Key("p384", "ES384")
P521 = Key("p521", "ES512")
DUAL = Key("dual", "ES256", "ML-DSA-87")
DUAL65 = Key("dual65", "Ed25519", "ML-DSA-65")
OTHER_PQ = MlDsa("other pq", "ML-DSA-87")


def flip(sig: str) -> str:
    raw = bytearray(base64.b64decode(sig))
    raw[len(raw) // 2] ^= 1
    return base64.b64encode(bytes(raw)).decode()


# ── objects ──────────────────────────────────────────────────────────────────────────────────
def attestation(key):
    a = {"attester": {"name": "Test Regulator", "org_id": "27", "role": "regulator"},
         "statement": "Reviewed and approved (TEST)", "artifact_hash": "a" * 64, "artifact_version": "1.2.0",
         "attested_at": "2026-12-05T00:00:00.000Z", "revoked_at": None}
    return key.sign_into(a, attestation_payload(a))


def query_statement(key):
    st = {"type": "nomos.authority_query.statement/1", "query_id": "q_test_1",
          "artifact": {"id": "test-authority", "version": "1.0.0", "seal_hash": "b" * 64},
          "inputs": {"amount": 1200}, "verdict": "AUTHORIZED", "outcome_code": None, "matched_rule_id": "r1",
          "open_higher_priority_count": 0, "rules_evaluated_digest": "c" * 64, "evaluator_version": "test/1",
          "queried_at": "2026-12-05T00:00:00.000Z", "audit_hash": "d" * 64}
    return key.sign_into({"statement": st}, jcs(st), sig="value", pq_sig="pq_value")


def catalogue(key):
    c = {"catalogue": "nomos-authorities", "spec": "NOMOS-SPEC-013 (Draft)", "generated_at": "2026-12-05T00:00:00.000Z",
         "base": "https://registry.example", "log_head": {"size": 2, "hash": "e" * 64},
         "authorities": [{"name": "test-authority", "artifact_id": "test-authority", "title": "Test", "version": "1.0.0",
                          "seal_hash": "b" * 64, "status": "listed"}]}
    return key.sign_into(c, catalogue_payload(c))


def head(key, log):
    h = {"size": 3, "hash": "f" * 64, "at": "2026-12-05T00:00:00.000Z"}
    if log != "nomos-exchange-log":
        h["log"] = log
    return key.sign_into(h, head_payload(log, h))


LOG = "registrar:test.example"


def key_entry(in_force, new):
    e = {"kind": "key", "seq": 4, "prev_hash": "9" * 64, "name": new.kid, "entry": {"public_key_pem": new.c.pem}}
    if new.q:
        e["entry"].update(pq_algorithm=new.q.suite, pq_public_key_pem=new.q.pem)
    payload = key_entry_payload(LOG, e)
    e["entry"]["signature"] = in_force.c.sign(payload)
    if in_force.q:
        e["entry"]["pq_signature"] = in_force.q.sign(payload)
    return e


# ── cases ────────────────────────────────────────────────────────────────────────────────────
cases = []


def case(name, spec, kind, key, obj, valid, reason=None, why="", log=None):
    got = verify_object(kind, obj, key if isinstance(key, dict) else key.trusted(), log)
    assert got == (valid, reason), f"{name}: reference gives {got}, expected {(valid, reason)}"
    c = {"name": name, "spec": spec, "kind": kind, "key": key if isinstance(key, dict) else key.trusted(),
         "object": obj, "expected": {"valid": valid, "reason": reason}, "why": why}
    if log:
        c["log"] = log
    cases.append(c)


KINDS = [
    ("attestation", "NOMOS-SPEC-004 1.5.0", lambda k: attestation(k), None, "signature", "pq_signature"),
    ("query_statement", "NOMOS-SPEC-005 1.7.0", lambda k: query_statement(k), None, "value", "pq_value"),
    ("catalogue", "NOMOS-SPEC-013 0.2.0", lambda k: catalogue(k), None, "signature", "pq_signature"),
    ("exchange_head", "NOMOS-SPEC-013 0.2.0", lambda k: head(k, "nomos-exchange-log"), "nomos-exchange-log", "signature", "pq_signature"),
    ("registrar_head", "NOMOS-SPEC-014 0.5.0", lambda k: head(k, LOG), LOG, "signature", "pq_signature"),
]

for kind, spec, make, log, sig, pq in KINDS:
    case(f"{kind}_ed25519", spec, kind, ED, make(ED), True, why="a classical Ed25519 key, as before 0.4.0", log=log)
    case(f"{kind}_es384", spec, kind, P384, make(P384), True, why="a P-384 key signs under ES384", log=log)
    case(f"{kind}_dual", spec, kind, DUAL, make(DUAL), True, why="a dual key: both signatures verify", log=log)
    o = make(DUAL); del o[pq]; del o["pq_algorithm"]
    case(f"{kind}_dual_pq_stripped", spec, kind, DUAL, o, False, "dual_signature_required",
         "the ML-DSA half removed: the key is dual, so the object is not a valid classical one", log=log)
    o = make(DUAL); o[pq] = flip(o[pq])
    case(f"{kind}_dual_pq_forged", spec, kind, DUAL, o, False, "bad_signature", "a forged ML-DSA signature", log=log)
    o = make(DUAL); o[sig] = flip(o[sig])
    case(f"{kind}_dual_classical_forged", spec, kind, DUAL, o, False, "bad_signature",
         "a valid ML-DSA half does not rescue a forged classical half", log=log)
    o = make(ED); o["pq_algorithm"] = "ML-DSA-87"; o[pq] = OTHER_PQ.sign(b"anything")
    case(f"{kind}_stray_pq_on_classical", spec, kind, ED, o, False, "unexpected_pq_signature",
         "an ML-DSA signature on an object whose key is classical is refused, not ignored", log=log)

o = attestation(DUAL65)
case("attestation_dual_ml_dsa_65", "NOMOS-SPEC-004 1.5.0", "attestation", DUAL65, o, True,
     why="either ML-DSA level is accepted where the object's specification does not require ML-DSA-87")
o = attestation(DUAL65); o["pq_algorithm"] = "ML-DSA-87"
case("attestation_pq_level_mismatch", "NOMOS-SPEC-004 1.5.0", "attestation", DUAL65, o, False, "pq_level",
     "pq_algorithm must be the dual key's published level")
o = attestation(P521)
case("attestation_es512", "NOMOS-SPEC-004 1.5.0", "attestation", P521, o, True, why="a P-521 key signs under ES512")
o = attestation(P384); o["algorithm"] = "ES256"
case("attestation_algorithm_not_the_keys_suite", "NOMOS-SPEC-004 1.5.0", "attestation", P384, o, False, "suite_key_mismatch",
     "the suite is fixed by the key; a P-384 key never verifies under ES256")

spec14 = "NOMOS-SPEC-014 0.5.0"
case("registrar_key_entry_classical_to_dual", spec14, "registrar_key_entry", ED, key_entry(ED, DUAL), True,
     why="a classical key rotates to a dual key; the new ML-DSA key is signed into the entry", log=LOG)
case("registrar_key_entry_dual_to_dual", spec14, "registrar_key_entry", DUAL, key_entry(DUAL, DUAL65), True,
     why="a dual key in force signs the rotation with both halves", log=LOG)
case("registrar_key_entry_dual_to_classical", spec14, "registrar_key_entry", DUAL, key_entry(DUAL, P384), True,
     why="leaving a dual key is allowed, and is an act of both halves", log=LOG)
e = key_entry(DUAL, P384); del e["entry"]["pq_signature"]
case("registrar_key_entry_dual_pq_stripped", spec14, "registrar_key_entry", DUAL, e, False, "dual_signature_required",
     "a rotation away from a dual key without its ML-DSA signature is refused", log=LOG)
e = key_entry(ED, DUAL); e["entry"]["pq_public_key_pem"] = OTHER_PQ.pem
case("registrar_key_entry_new_pq_key_swapped", spec14, "registrar_key_entry", ED, e, False, "bad_signature",
     "the new ML-DSA key is signed into the entry: substituting another breaks the signature", log=LOG)
e = key_entry(ED, P384); e["entry"]["pq_signature"] = OTHER_PQ.sign(b"anything")
case("registrar_key_entry_stray_pq", spec14, "registrar_key_entry", ED, e, False, "unexpected_pq_signature",
     "a classical key in force does not sign with an ML-DSA half", log=LOG)

out = {"spec": "NOMOS-SPEC-010 0.4.0 §6a", "description": __doc__.strip().splitlines()[0], "cases": cases}
with open(os.path.join(HERE, "vectors.json"), "w") as f:
    json.dump(out, f, indent=2, sort_keys=False)
    f.write("\n")
with open(FIXTURE, "w") as f:
    json.dump(dict(sorted(used.items())), f, indent=0, sort_keys=True)
    f.write("\n")
print(f"{len(cases)} cases")
