"""NOMOS-SPEC-010 0.4.0 §6a vectors through the Python reference (python/nomosprotocol/detached.py).

    python3 detached-vectors/check.py
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "python"))
from nomosprotocol.detached import verify_object  # noqa: E402

cases = json.load(open(os.path.join(HERE, "vectors.json")))["cases"]
failed = 0
for c in cases:
    got = verify_object(c["kind"], c["object"], c["key"], c.get("log"))
    want = (c["expected"]["valid"], c["expected"]["reason"])
    if got != want:
        failed += 1
        print(f"  FAIL  {c['name']}: got {got}, expected {want}")
print(f"{len(cases) - failed} passed, {failed} failed")
sys.exit(1 if failed else 0)
