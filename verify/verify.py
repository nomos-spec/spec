#!/usr/bin/env python3
"""
NOMOS-SPEC-001 Reference Verifier (Python)

Verifies the cryptographic seal of a .nomos artifact — offline, with no call to any NOMOS
server. Two independent checks (both must pass):

  1. integrity   — recompute the JCS/SHA-256 payload hash and compare to seal.hash
  2. authenticity — verify the signature:
        · Ed25519 (RECOMMENDED) — against a PUBLIC key. Anyone can do this; the public key
          cannot forge a seal. Fetch it once from /.well-known/nomos-signing-keys (--url) or
          pass it directly (--pubkey). This is what makes a sealed .nomos independently
          verifiable rather than "trust-me".
        · HMAC-SHA256 (legacy) — symmetric; needs the shared secret, so only the sealing
          authority can verify. Not third-party verifiable.

Usage:
    python verify.py <artifact.nomos> --url https://nomosprotocol.com   # fetch the public key
    python verify.py <artifact.nomos> --pubkey signing_key.pub.pem       # fully offline
    python verify.py <artifact.nomos> --key <hex-or-raw>                 # legacy HMAC seals
    python verify.py <artifact.nomos>                                    # integrity + structure only

Requirements:
    Python 3.8+ standard library. Ed25519 verification additionally needs `cryptography`
    (pip install cryptography); the integrity check and HMAC path are stdlib-only.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import urllib.request
from typing import Any, Optional


# ---------------------------------------------------------------------------
# RFC 8785 JSON Canonicalization Scheme (JCS) — minimal implementation
# ---------------------------------------------------------------------------

# The one shared implementation (python/nomosprotocol/jcs.py): ECMAScript number output, keys sorted by
# UTF-16 code unit, strings unescaped. This file used to carry its own copy, which wrote 4.0 as
# "4.0" and 1e-7 as "1e-07" and escaped non-ASCII keys, so it computed a different hash than the
# sealer for any artifact containing such a value, and reported a genuine seal as tampered.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from nomosprotocol.jcs import jcs as jcs_canonicalize  # noqa: E402



# ---------------------------------------------------------------------------
# Public key discovery
# ---------------------------------------------------------------------------

def fetch_public_key(base_url: str, kid: Optional[str]) -> Optional[str]:
    """Fetch the published verification key set and return the PEM matching `kid`."""
    url = base_url.rstrip("/") + "/.well-known/nomos-signing-keys"
    with urllib.request.urlopen(url, timeout=15) as resp:
        keys = json.loads(resp.read()).get("keys", [])
    if not keys:
        return None
    match = next((k for k in keys if k.get("kid") == kid), keys[0])
    return match.get("public_key_pem")


# ---------------------------------------------------------------------------
# Seal verification
# ---------------------------------------------------------------------------

def verify_artifact(artifact_path: str, seal_key: Optional[bytes], pubkey_pem: Optional[str], base_url: Optional[str], pq_pubkey_pem: Optional[str] = None) -> None:
    with open(artifact_path, "r", encoding="utf-8") as f:
        artifact = json.load(f)

    seal = artifact.get("seal") or {}
    meta = artifact.get("meta") or {}
    alg = seal.get("signature_algorithm") or seal.get("algorithm") or ""
    print(f"\nVerifying: {artifact_path}")
    print(f"  artifact_id : {meta.get('artifact_id')}")
    print(f"  version     : {meta.get('version')}")
    print(f"  algorithm   : {alg}    kid={seal.get('kid', '—')}")

    if not seal or seal.get("status") == "draft":
        _fail("Artifact is not sealed")

    # --- 1. Integrity: recompute the canonical payload hash (offline, no key) ---
    # Excludes both `seal` (can't cover itself) and `attestations` (NOMOS-SPEC-004 —
    # added after sealing by third parties; including them would break every seal
    # the moment an attestation is added or revoked). See spec §8.2.
    payload = {k: v for k, v in artifact.items() if k not in ("seal", "attestations")}
    computed_hash = hashlib.sha256(jcs_canonicalize(payload)).hexdigest()
    stored_hash = seal.get("hash", "")
    if computed_hash != stored_hash:
        _fail(f"Hash mismatch — payload modified after sealing.\n  stored  : {stored_hash}\n  computed: {computed_hash}")
    print(f"  [OK] Payload hash matches: {computed_hash[:16]}...")

    # --- 2. Authenticity: verify the signature ---
    if alg in _ASYMMETRIC:
        _verify_asymmetric(seal, alg, pubkey_pem, base_url, pq_pubkey_pem)
    elif alg == "HMAC-SHA256":
        _verify_hmac(seal, computed_hash, seal_key)
    else:
        _fail(f"Unsupported seal algorithm: {alg!r}")

    # --- 3. Advisory: verification tier + conflicts at seal time ---
    print(f"  [OK] Verification tier: {meta.get('verification_tier', 'N/A')}")
    review = (artifact.get("provenance") or {}).get("review_summary") or {}
    pending = review.get("pending_at_seal", 0)
    print(f"  [WARN] {pending} unresolved conflict(s) at seal time." if pending else "  [OK] No unresolved conflicts recorded at seal time.")

    print("\nResult: VALID\n")


# Seal suites: the NOMOS-SPEC-010 suites (0.3.0) a seal can carry, plus RS256 from NOMOS-SPEC-001 §8.3.
_ECDSA = {  # suite -> (P1363 signature length, group order n, hash name)
    "ES256": (64, 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551, "SHA256"),
    "ES384": (96, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973, "SHA384"),
    "ES512": (132, int("01" + "FF" * 32 + "FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", 16), "SHA512"),
}
_MLDSA = {"ML-DSA-65": 3309, "ML-DSA-87": 4627}
_ASYMMETRIC = {"Ed25519", "RS256", *_ECDSA, *_MLDSA}


def _check_signature(alg: str, pub, sig: bytes, data: bytes) -> bool:
    """True when `sig` is a valid `alg` signature over `data`. ECDSA follows NOMOS-SPEC-010 §4.1
    (P1363 r||s of the suite's length, each in [1, n-1], low-S); ML-DSA §4.2 (pure, empty context)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    try:
        if alg in _ECDSA:
            length, n, hash_name = _ECDSA[alg]
            if len(sig) != length:
                return False
            r, s = int.from_bytes(sig[:length // 2], "big"), int.from_bytes(sig[length // 2:], "big")
            if not (1 <= r < n and 1 <= s <= n // 2):
                return False
            pub.verify(encode_dss_signature(r, s), data, ec.ECDSA(getattr(hashes, hash_name)()))
        elif alg == "RS256":
            pub.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        elif alg in _MLDSA:
            if len(sig) != _MLDSA[alg]:
                return False
            pub.verify(sig, data)
        else:  # Ed25519
            pub.verify(sig, data)
    except (InvalidSignature, TypeError, ValueError):
        return False
    return True


def _kid_of(pem: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    der = load_pem_public_key(pem.encode()).public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")[:16]


def _fetch_pq_key(base_url: str, kid: Optional[str]) -> Optional[str]:
    """NOMOS-SPEC-001 amendment 2.7.0 §8.4: a dual key's entry also carries its ML-DSA key."""
    with urllib.request.urlopen(base_url.rstrip("/") + "/.well-known/nomos-signing-keys", timeout=15) as resp:
        keys = json.loads(resp.read()).get("keys", [])
    match = next((k for k in keys if k.get("kid") == kid), None)
    return match.get("pq_public_key_pem") if match else None


def _verify_asymmetric(seal: dict, alg: str, pubkey_pem: Optional[str], base_url: Optional[str], pq_pubkey_pem: Optional[str] = None) -> None:
    try:
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError:
        _fail("Signature verification needs the `cryptography` package (pip install cryptography), or use verify.ts.")

    if pubkey_pem is None and base_url:
        pubkey_pem = fetch_public_key(base_url, seal.get("kid"))
    if pubkey_pem is None:
        _fail("Provide the published public key with --pubkey <pem> or --url <host> (fetches /.well-known/nomos-signing-keys).")

    # The signature is over the canonical bytes of {hash, signed_by} — exactly what the sealer signed.
    signed_payload = jcs_canonicalize({"hash": seal.get("hash"), "signed_by": seal.get("signed_by")})
    sig = base64.b64decode(seal.get("signature", ""))
    pub = load_pem_public_key(pubkey_pem.encode("utf-8"))
    if not _check_signature(alg, pub, sig, signed_payload):
        _fail("Signature does not verify — forged, wrong key, or the seal was altered.")
    print(f"  [OK] {alg} signature verified against the published PUBLIC key (no secret, no server call).")
    # NOMOS-SPEC-001 amendment 2.7.0 §8.3a: a dual sealing key's seal must carry its ML-DSA-87 signature
    if pq_pubkey_pem is None and base_url:
        pq_pubkey_pem = _fetch_pq_key(base_url, seal.get("kid"))
    has_pq = any(f in seal for f in ("pq_kid", "pq_signature_algorithm", "pq_signature"))
    if pq_pubkey_pem:
        if not all(seal.get(f) for f in ("pq_kid", "pq_signature_algorithm", "pq_signature")):
            _fail("The sealing key is dual, but the seal has no ML-DSA signature (dual_signature_required).")
        if seal["pq_signature_algorithm"] != "ML-DSA-87":
            _fail("A dual seal's ML-DSA signature must be ML-DSA-87 (pq_level).")
        if seal["pq_kid"] != _kid_of(pq_pubkey_pem):
            _fail("The seal's pq_kid is not the ML-DSA key's id.")
        if not _check_signature("ML-DSA-87", load_pem_public_key(pq_pubkey_pem.encode("utf-8")), base64.b64decode(seal["pq_signature"]), signed_payload):
            _fail("The ML-DSA signature does not verify — forged, wrong key, or the seal was altered.")
        print("  [OK] ML-DSA-87 signature verified: the seal does not rest on elliptic curves alone.")
    elif has_pq:
        _fail("The seal carries an ML-DSA signature, but no ML-DSA key was given: pass --pq-pubkey <pem>, or --url to fetch the published dual key.")


def _verify_hmac(seal: dict, computed_hash: str, seal_key: Optional[bytes]) -> None:
    if seal_key is None:
        print("  [SKIP] HMAC (symmetric) seal — needs the shared secret; not third-party verifiable.")
        print("         Pass --key to verify, or re-seal with an Ed25519 key for public verifiability.")
        return
    computed_sig = hmac.new(seal_key, computed_hash.encode("ascii"), hashlib.sha256).hexdigest()
    stored_sig = seal.get("sig") or seal.get("signature") or ""
    if not hmac.compare_digest(computed_sig, stored_sig):
        _fail("HMAC signature mismatch — wrong key or tampered hash field.")
    print("  [OK] HMAC signature verified (symmetric — required the shared secret).")


def _fail(msg: str) -> None:
    print(f"\n  [FAIL] {msg}\n\nResult: INVALID\n")
    sys.exit(1)


def main() -> None:
    p = argparse.ArgumentParser(description="Verify a sealed .nomos artifact — offline")
    p.add_argument("artifact", help="Path to the .nomos file")
    p.add_argument("--pubkey", help="Path to the published Ed25519 public key (PEM) — fully offline")
    p.add_argument("--pq-pubkey", help="Path to the published ML-DSA-87 key of a dual sealing key (PEM)")
    p.add_argument("--url", help="Base URL to fetch the published key from /.well-known/nomos-signing-keys")
    p.add_argument("--key", help="Legacy HMAC seals only: hex-encoded or raw shared secret")
    p.add_argument("--key-env", help="Env var holding the HMAC secret", default="NOMOS_SEAL_KEY")
    args = p.parse_args()

    pubkey_pem = None
    if args.pubkey:
        with open(args.pubkey, "r", encoding="utf-8") as f:
            pubkey_pem = f.read()

    seal_key: Optional[bytes] = None
    raw = args.key or os.environ.get(args.key_env)
    if raw:
        raw = raw.strip()
        try:
            seal_key = bytes.fromhex(raw)
        except ValueError:
            seal_key = raw.encode("utf-8")

    pq_pubkey_pem = None
    if args.pq_pubkey:
        with open(args.pq_pubkey, "r", encoding="utf-8") as f:
            pq_pubkey_pem = f.read()
    verify_artifact(args.artifact, seal_key, pubkey_pem, args.url, pq_pubkey_pem)


if __name__ == "__main__":
    main()
