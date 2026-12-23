"""Checks reference.py against vectors.json.   python3 enforcement-vectors/check.py enforcement-vectors/vectors.json"""
import json, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import reference as R
v = json.load(open(sys.argv[1])); bad = 0; n = 0
def eq(sec, c, got):
    global bad, n; n += 1
    if got != c["expected"]: bad += 1; print(f"FAIL {sec}/{c['name']}: expected {c['expected']}, got {got}")
for c in v["call_digests"]: eq("call_digests", c, R.call_digest(c["tool"], c["args"]))
for c in v["audit_hashes"]: eq("audit_hashes", c, R.audit_hash(c["artifact_seal_hash"], c["tool"], c["inputs"], c["verdict"], c["rule"], c.get("binding_digest")))
for c in v["governed"]: eq("governed", c, R.governs(c["binding_file"], c["gateway"], c["tool_key"]))
for c in v["approvals"]: eq("approvals", c, {"usable": R.approval_usable(c["call"], c["policy"], c["artifact"], c["evaluation"], c["required"], c["approval"], c["now"], c["revoked_since"])})
for c in v["decisions"]: eq("decisions", c, R.decide(c["policies"], c["fail_open_when_unavailable"]))
for c in v["setups"]: eq("setups", c, R.effective_setup(c["computer"], c["user"], c.get("user_overrides")))
print(f"{n - bad}/{n} enforcement vectors pass")
sys.exit(1 if bad else 0)
