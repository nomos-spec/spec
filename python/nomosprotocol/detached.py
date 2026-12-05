"""Detached signatures, classical or dual (NOMOS-SPEC-010 0.4.0 §6a).

One rule for every signed NOMOS object that is not a seal, certificate, Act statement or revocation:
attestations (NOMOS-SPEC-004 1.5.0), query statements (NOMOS-SPEC-005 1.7.0), the registry catalogue
and log head (NOMOS-SPEC-013 0.2.0), registrar heads and key entries (NOMOS-SPEC-014 0.5.0).

  key      the key the verifier trusts for the object's kid:
           {"public_key_pem": ..., "pq_algorithm"?: "ML-DSA-65" | "ML-DSA-87", "pq_public_key_pem"?: ...}
  object   carries `algorithm` and the classical signature, and `pq_algorithm` and the ML-DSA
           signature when signed by a dual key.

The verifying key decides what is required, never the object.
"""
from typing import Any, Dict, Optional, Tuple

from . import suites
from .jcs import jcs

CLASSICAL = ("Ed25519", "ES256", "ES384", "ES512")
PQ = ("ML-DSA-65", "ML-DSA-87")
SIGNATURE_MEMBERS = ("algorithm", "kid", "signature", "pq_algorithm", "pq_signature")
CLASSICAL_FOR_TYPE = {"Ed25519": "Ed25519", "P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}


def is_dual(key: Dict[str, Any]) -> bool:
    return bool(key.get("pq_public_key_pem"))


def verify_detached(payload: bytes, obj: Dict[str, Any], key: Dict[str, Any], *,
                    sig: str = "signature", pq_sig: str = "pq_signature",
                    require_pq: Optional[str] = None) -> Tuple[bool, Optional[str]]:
    """(valid, reason). `sig`/`pq_sig` name the signature members (`value`/`pq_value` in SPEC-005)."""
    if not isinstance(obj, dict):
        return False, "bad_encoding"
    alg = obj.get("algorithm")
    if alg not in CLASSICAL:
        return False, "unknown_suite" if alg not in suites.SUITES else "suite_key_mismatch"
    ok, reason = suites.verify(alg, key.get("public_key_pem"), payload, {"signature": obj.get(sig)})
    if not ok:
        return False, reason
    has_pq = "pq_algorithm" in obj or pq_sig in obj
    if not is_dual(key):
        return (False, "unexpected_pq_signature") if has_pq else (True, None)
    level = key.get("pq_algorithm")
    if level not in PQ:
        return False, "invalid_key"
    if require_pq and level != require_pq:
        return False, "pq_level"
    if obj.get(pq_sig) is None:
        return False, "dual_signature_required"
    if obj.get("pq_algorithm") != level:
        return False, "pq_level"
    return suites.verify(level, key["pq_public_key_pem"], payload, {"signature": obj.get(pq_sig)})


def without_signatures(obj: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in obj.items() if k not in SIGNATURE_MEMBERS}


# ── the payload of each object ───────────────────────────────────────────────────────────────
def attestation_payload(a: Dict[str, Any]) -> bytes:
    """NOMOS-SPEC-004 §2.3."""
    return jcs({k: a.get(k) for k in ("artifact_hash", "artifact_version", "attester", "statement", "attested_at")})


def catalogue_payload(c: Dict[str, Any]) -> bytes:
    """NOMOS-SPEC-013 §2: the object without its signature members."""
    return jcs(without_signatures(c))


def head_payload(log: str, h: Dict[str, Any]) -> bytes:
    """NOMOS-SPEC-013 §3.3 (log "nomos-exchange-log") and NOMOS-SPEC-014 §2.1."""
    return jcs({"log": log, "size": h.get("size"), "hash": h.get("hash"), "at": h.get("at")})


def key_entry_payload(log: str, e: Dict[str, Any]) -> bytes:
    """NOMOS-SPEC-014 §2.2: the new key, and its ML-DSA key when it is dual, signed into the entry."""
    body = e.get("entry") or {}
    p = {"log": log, "seq": e.get("seq"), "prev_hash": e.get("prev_hash"), "kid": e.get("name"),
         "public_key_pem": body.get("public_key_pem")}
    if "pq_public_key_pem" in body or "pq_algorithm" in body:
        p["pq_algorithm"] = body.get("pq_algorithm")
        p["pq_public_key_pem"] = body.get("pq_public_key_pem")
    return jcs(p)


def key_entry_new_key(e: Dict[str, Any]) -> Dict[str, Any]:
    body = e.get("entry") or {}
    k = {"public_key_pem": body.get("public_key_pem")}
    if body.get("pq_public_key_pem"):
        k.update(pq_algorithm=body.get("pq_algorithm"), pq_public_key_pem=body["pq_public_key_pem"])
    return k


def verify_object(kind: str, obj: Dict[str, Any], key: Dict[str, Any], log: Optional[str] = None) -> Tuple[bool, Optional[str]]:
    """Verify one object of a known kind under the trusted key."""
    if kind == "attestation":
        return verify_detached(attestation_payload(obj), obj, key)
    if kind == "query_statement":
        return verify_detached(jcs(obj.get("statement")), obj, key, sig="value", pq_sig="pq_value")
    if kind == "catalogue":
        return verify_detached(catalogue_payload(obj), obj, key)
    if kind in ("exchange_head", "registrar_head"):
        return verify_detached(head_payload(log or "nomos-exchange-log", obj), obj, key)
    if kind == "registrar_key_entry":
        body = obj.get("entry") or {}
        new = key_entry_new_key(obj)
        if suites.compute_kid(new["public_key_pem"]) != obj.get("name"):
            return False, "rotation_invalid"
        if new.get("pq_public_key_pem"):
            ktype, _, reason = suites.load_key(new["pq_public_key_pem"])
            if reason or ktype != new.get("pq_algorithm"):
                return False, "invalid_key"
        # 0.4.0 entries name no suite: the key in force fixes it, for both halves.
        ktype, _, reason = suites.load_key(key.get("public_key_pem"))
        if reason:
            return False, reason
        signed = {"algorithm": CLASSICAL_FOR_TYPE.get(ktype), "signature": body.get("signature")}
        if "pq_signature" in body:
            signed["pq_signature"] = body["pq_signature"]
            signed["pq_algorithm"] = key.get("pq_algorithm")
        return verify_detached(key_entry_payload(log, obj), signed, key)
    return False, "unknown_kind"
