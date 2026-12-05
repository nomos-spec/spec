"""Signing and building the objects of NOMOS-SPEC-001, -007, -008 and -009: seals, key certificates,
testimony, consents, in-force statements, revocations, Acts, and the certificates an Act presents.

Every payload is exactly the one the specification names, canonicalized with RFC 8785 (jcs.py)
and signed under a NOMOS-SPEC-010 suite (suites.py). The same functions the reference vector
generators use.

A `Signer` is anything with `kid`, `public_key_pem`, `algorithm` ("Ed25519", "ES256", "ES384" or
"ES512") and `sign(payload: bytes) -> str` (base64, the suite's encoding). `local_signer()` wraps a
private key held in this process; in production, pass one backed by your KMS or HSM.

A dual key (NOMOS-SPEC-007 rev. 1.12.0) is a Signer whose `pq` attribute is a second Signer with an
ML-DSA `algorithm`. Every producer below then adds the ML-DSA signature over the same bytes.
"""
from __future__ import annotations

import base64
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa

from . import suites
from .act import binding_digest, consent_payload, in_force_payload, testimony_payload
from .chain import cert_payload, fingerprint, revocation_list_payload, revocation_payload
from .jcs import jcs, sha256_hex

MAX_PRESENTED = 20


class Signer(Protocol):
    kid: str
    public_key_pem: str
    algorithm: str
    def sign(self, payload: bytes) -> str: ...


@dataclass
class LocalSigner:
    """A Signer over a private key in this process: for development, tests and offline roots.
    `pq`, when set, is the ML-DSA half of a dual key (NOMOS-SPEC-007 rev. 1.12.0 §3.0)."""
    kid: str
    public_key_pem: str
    algorithm: str
    _key: Any
    pq: Optional["LocalSigner"] = None

    def sign(self, payload: bytes) -> str:
        # Ed25519 signs the payload; ECDSA the suite's hash of it, P1363 r‖s, low-S, deterministic
        # nonces; ML-DSA the payload itself, pure, empty context, hedged (NOMOS-SPEC-010 §4, §6).
        if self.algorithm == "Ed25519": return suites.sign_ed25519(self._key, payload)
        if self.algorithm in ("ML-DSA-65", "ML-DSA-87"): return suites.sign_mldsa(self._key, payload)
        return suites.sign_ecdsa(self.algorithm, self._key, payload)

    def private_key_pem(self) -> str:
        return self._key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


_CURVE_SUITE = {"secp256r1": "ES256", "secp384r1": "ES384", "secp521r1": "ES512"}


def _wrap(key) -> LocalSigner:
    if isinstance(key, ed25519.Ed25519PrivateKey): alg = "Ed25519"
    elif isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name in _CURVE_SUITE: alg = _CURVE_SUITE[key.curve.name]
    elif isinstance(key, mldsa.MLDSA65PrivateKey): alg = "ML-DSA-65"
    elif isinstance(key, mldsa.MLDSA87PrivateKey): alg = "ML-DSA-87"
    else: raise ValueError("not a NOMOS-SPEC-010 key: Ed25519, P-256, P-384, P-521, ML-DSA-65 or ML-DSA-87")
    pem = suites.public_pem(key)
    return LocalSigner(kid=suites.compute_kid(pem), public_key_pem=pem, algorithm=alg, _key=key)


def local_signer(private_key_pem: str) -> LocalSigner:
    """A signer from a PKCS#8 (or SEC1, for P-256) PEM private key."""
    return _wrap(serialization.load_pem_private_key(private_key_pem.encode(), password=None))


def generate_signer(algorithm: str = "Ed25519") -> LocalSigner:
    """A fresh in-memory key. For development and tests."""
    if algorithm == "Ed25519": return _wrap(ed25519.Ed25519PrivateKey.generate())
    curve = {"ES256": ec.SECP256R1, "ES384": ec.SECP384R1, "ES512": ec.SECP521R1}.get(algorithm)
    if curve: return _wrap(ec.generate_private_key(curve()))
    if algorithm == "ML-DSA-65": return _wrap(mldsa.MLDSA65PrivateKey.generate())
    if algorithm == "ML-DSA-87": return _wrap(mldsa.MLDSA87PrivateKey.generate())
    raise ValueError("algorithm must be a NOMOS-SPEC-010 suite other than WebAuthn-ES256")


def dual_signer(classical: LocalSigner, pq: LocalSigner) -> LocalSigner:
    """A dual key (NOMOS-SPEC-007 rev. 1.12.0 §3.0): `classical` named by its kid, carrying `pq`.
    The classical key must never have signed alone (§3.0); make both fresh."""
    if classical.algorithm not in ("Ed25519", "ES256", "ES384", "ES512"): raise ValueError("the classical half must be Ed25519 or ECDSA")
    if pq.algorithm not in ("ML-DSA-65", "ML-DSA-87"): raise ValueError("the second half must be ML-DSA-65 or ML-DSA-87")
    return LocalSigner(kid=classical.kid, public_key_pem=classical.public_key_pem, algorithm=classical.algorithm, _key=classical._key, pq=pq)


def generate_dual_signer(algorithm: str = "Ed25519", pq_algorithm: str = "ML-DSA-87") -> LocalSigner:
    """A fresh dual key. For development and tests."""
    return dual_signer(generate_signer(algorithm), generate_signer(pq_algorithm))


def _with_pq(obj: Dict[str, Any], signer: Any, payload: bytes, alg_field: str = "pq_algorithm",
             sig_field: str = "pq_signature", kid_field: Optional[str] = None) -> Dict[str, Any]:
    """NOMOS-SPEC-008 rev. 0.10.0 §2: a dual signer's ML-DSA signature over the same bytes."""
    pq = getattr(signer, "pq", None)
    if pq is None: return obj
    if kid_field: obj[kid_field] = pq.kid
    obj[alg_field] = pq.algorithm
    obj[sig_field] = pq.sign(payload)
    return obj


def seeded_signer(seed: str) -> LocalSigner:
    """A deterministic Ed25519 key from a seed: the same test key everywhere. The seed is the key;
    never use one for anything real. Byte-identical to @nomosprotocol/sdk's seededSigner()."""
    return _wrap(suites.ed25519_key_from_seed(seed.encode()))


def iso(t: datetime) -> str:
    """ISO 8601 UTC with milliseconds, as JavaScript's toISOString() writes it."""
    t = t.astimezone(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


# ── NOMOS-SPEC-007 ─────────────────────────────────────────────────────────────────────────
def certify(parent: Signer, child_kid: str, child_public_key_pem: str, *, expires_at: datetime,
            scope: Optional[str] = None, issued_at: Optional[datetime] = None,
            child_pq_public_key_pem: Optional[str] = None) -> dict:
    """§3: `parent` certifies the child key within `scope` until `expires_at`. A dual parent
    (rev. 1.12.0) also states the child's ML-DSA key, or that it has none, and signs with both keys."""
    dual = getattr(parent, "pq", None) is not None
    if child_pq_public_key_pem is not None and not dual:
        raise ValueError("only a dual parent can certify a dual key (NOMOS-SPEC-007 rev. 1.12.0 §3.3)")
    c: Dict[str, Any] = {"parent_kid": parent.kid, "child_kid": child_kid, "child_public_key_pem": child_public_key_pem}
    if dual: c["child_pq_public_key_pem"] = child_pq_public_key_pem
    if scope: c["scope"] = scope
    c["issued_at"] = iso(issued_at or now_utc()); c["expires_at"] = iso(expires_at)
    c["algorithm"] = parent.algorithm
    payload = jcs(cert_payload(c))
    c["signature"] = parent.sign(payload)
    return _with_pq(c, parent, payload)


def certify_signer(parent: Signer, child: Any, **kw) -> dict:
    """certify() for a Signer: its key, and its ML-DSA half when it is dual."""
    pq = getattr(child, "pq", None)
    return certify(parent, child.kid, child.public_key_pem, child_pq_public_key_pem=pq.public_key_pem if pq else None, **kw)


def sign_revocation(parent: Signer, *, kid: Optional[str] = None, certificate: Optional[dict] = None,
                    reason: str, issued_at: Optional[datetime] = None) -> dict:
    """rev. 1.10 §5.1: revoke a key the parent certified, or one certificate it issued."""
    if (kid is None) == (certificate is None): raise ValueError("give exactly one of kid or certificate")
    if certificate is not None and certificate.get("parent_kid") != parent.kid:
        raise ValueError("only the parent that issued a certificate can revoke it")
    st: Dict[str, Any] = {"revoked_kid": kid} if kid else {"revoked_fingerprint": fingerprint(certificate)}
    st.update({"reason": reason, "issued_at": iso(issued_at or now_utc())})
    payload = jcs(revocation_payload(st))
    return _with_pq({**st, "kid": parent.kid, "algorithm": parent.algorithm, "signature": parent.sign(payload)}, parent, payload)


def sign_revocation_list(signer: Signer, statements: List[dict], key_certs: Iterable[dict] = (), generated_at: Optional[datetime] = None) -> dict:
    """rev. 1.10 §5.3: a signed, dated list carrying the certificates that make it checkable."""
    lst: Dict[str, Any] = {"generated_at": iso(generated_at or now_utc()), "kid": signer.kid, "algorithm": signer.algorithm, "statements": statements}
    kc = list(key_certs)
    if kc: lst["key_certs"] = kc
    payload = jcs(revocation_list_payload(lst))
    lst["signature"] = signer.sign(payload)
    return _with_pq(lst, signer, payload)


# ── NOMOS-SPEC-001 §8 ──────────────────────────────────────────────────────────────────────
def seal(body: dict, issuer: Signer, signed_by: Any) -> dict:
    content = {k: v for k, v in body.items() if k not in ("seal", "attestations")}
    h = sha256_hex(jcs(content))
    payload = jcs({"hash": h, "signed_by": signed_by})
    s = {"status": "sealed", "hash": h, "canonicalization": "JCS", "signature_algorithm": issuer.algorithm,
         "kid": issuer.kid, "signed_by": signed_by, "signature": issuer.sign(payload)}
    # NOMOS-SPEC-001 amendment 2.7.0 §8.3a: a dual sealing key adds its ML-DSA signature
    return {**content, "seal": _with_pq(s, issuer, payload, "pq_signature_algorithm", "pq_signature", "pq_kid")}


# ── NOMOS-SPEC-008 ─────────────────────────────────────────────────────────────────────────
def sign_testimony(witness: Signer, *, claim: str, value: Any, about: Optional[str], valid_until: datetime, as_of: Optional[datetime] = None) -> dict:
    st = {"claim": claim, "value": value, "about": about, "as_of": iso(as_of or now_utc()), "valid_until": iso(valid_until), "kid": witness.kid, "algorithm": witness.algorithm}
    payload = jcs(testimony_payload(st))
    st["signature"] = witness.sign(payload)
    return _with_pq(st, witness, payload)


def sign_consent(approver: Signer, act: dict, role: str, decision: str = "approve") -> dict:
    c = {"binding_digest": binding_digest(act), "role": role, "decision": decision, "signed_at": iso(now_utc()), "kid": approver.kid, "algorithm": approver.algorithm}
    payload = jcs(consent_payload(c))
    c["signature"] = approver.sign(payload)
    return _with_pq(c, approver, payload)


def sign_in_force(issuer: Signer, artifact: dict, *, valid_until: datetime, as_of: Optional[datetime] = None) -> dict:
    st = {"artifact_id": artifact["meta"]["artifact_id"], "version": artifact["meta"]["version"], "seal_hash": artifact["seal"]["hash"],
          "as_of": iso(as_of or now_utc()), "valid_until": iso(valid_until), "kid": artifact["seal"]["kid"], "algorithm": issuer.algorithm}
    payload = jcs(in_force_payload(st))
    st["signature"] = issuer.sign(payload)
    return _with_pq(st, issuer, payload)


def build_act(*, relying_party: str, action: dict, artifact: dict, key_certs: List[dict], testimony: Optional[List[dict]] = None,
              presenter_facts: Optional[dict] = None, in_force: Optional[dict] = None, window_seconds: int = 300,
              now: Optional[datetime] = None) -> dict:
    """§2: assemble an Act. It needs no key: what makes it valid is what it carries. Issued a second
    in the past so a relying party whose clock is a moment behind still accepts it."""
    t = (now or now_utc()) - timedelta(seconds=1)
    act: Dict[str, Any] = {
        "act_version": "1", "act_id": f"act-{uuid.uuid4()}", "nonce": base64.b64encode(os.urandom(16)).decode(),
        "issued_at": iso(t), "expires_at": iso(t + timedelta(seconds=window_seconds)),
        "relying_party": relying_party, "action": action,
        "authority": {"artifact": artifact, "key_certs": key_certs, **({"in_force": in_force} if in_force else {})},
        "testimony": testimony or [], "consents": [],
    }
    if presenter_facts: act["presenter_facts"] = presenter_facts
    return act


# ── NOMOS-SPEC-009 0.2.0 §6.5 ──────────────────────────────────────────────────────────────
def relied_kids(act: dict) -> List[str]:
    kids = [((act.get("authority") or {}).get("artifact") or {}).get("seal", {}).get("kid")]
    kids += [t.get("kid") for t in act.get("testimony") or []] + [c.get("kid") for c in act.get("consents") or []]
    out: List[str] = []
    for k in kids:
        if isinstance(k, str) and k and k not in out: out.append(k)
    return out


def presented_certificates(available: Iterable[dict], act: dict) -> List[dict]:
    """The closure of `available` over the kids `act` relies on, each certificate once. Deterministic,
    so two carriers with the same certificates present the same set (carrier indifference)."""
    unique: Dict[str, dict] = {}
    for c in available: unique.setdefault(fingerprint(c), c)
    kids, chosen = set(relied_kids(act)), {}
    grew = True
    while grew:
        grew = False
        for fp, c in unique.items():
            if fp not in chosen and c.get("child_kid") in kids:
                chosen[fp] = c; kids.add(c.get("parent_kid")); grew = True
    return list(chosen.values())
