"""NOMOS-SPEC-012 0.2.0 reference: the parts of an enforcement point that can be decided exactly.

    call_digest      §4.2   the exact call an approval is bound to
    audit_hash       §6     the record anyone holding the artifact and the call recomputes
    governs          §3.1, §5   whether a policy governs a call, and in which mode
    approval_usable  §4.3   whether a person's approval may let this call run
    decide           §3.2–§3.6, §4.4, §5   whether a governed call runs, and which approvals it consumes
    effective_setup  §3.7   which binding file and policy service each policy uses

Messages to the agent (§3.8) and the record's storage (§6) are not decided here.
"""
from nomosprotocol.jcs import jcs, sha256_hex

RANK = {"denied": 1, "not_completed": 2, "incomplete": 3, "escalated": 4, "authorized": 5}
OUTCOME = {"AUTHORIZED": "allowed", "DENIED": "denied", "ESCALATED": "escalated", "INCOMPLETE": "incomplete"}


def call_digest(tool, args):
    return sha256_hex(jcs({"tool": tool, "args": args}))


def audit_hash(artifact_seal_hash, tool, inputs, verdict, rule, binding_digest=None):
    o = {"artifact": artifact_seal_hash, "tool": tool, "inputs": inputs, "outcome": OUTCOME[verdict], "rule": rule}
    if binding_digest is not None:
        o["bindings"] = binding_digest
    return "sha256:" + sha256_hex(jcs(o))


def governs(binding_file, gateway, tool_key):
    if binding_file is None:
        return {"governed": True, "mode": "enforce"} if gateway else {"governed": False, "mode": None}
    entry = (binding_file.get("tools") or {}).get(tool_key)
    if not entry or not entry.get("facts"):
        return {"governed": False, "mode": None}
    return {"governed": True, "mode": "enforce" if binding_file.get("reviewed") else "observe"}


def approval_usable(call, policy, artifact, evaluation, required, approval, now, revoked_since):
    if evaluation != "ESCALATED":
        return False
    if approval["call_digest"] != call_digest(call["tool"], call["args"]):
        return False
    if approval["policy"] != policy or approval["artifact"] != artifact:
        return False
    people = {a["id"] for a in approval["approvers"] if a["kind"] == "person" and required["role"] in a["roles"]}
    if len(people) < required["count"]:
        return False
    if approval["state"] != "approved" or not now < approval["expires_at"]:
        return False
    return not revoked_since


def _category(p, fail_open):
    a = p["answer"]
    if "failure" in a:
        if a["failure"] == "unavailable" and fail_open:
            return "authorized", True
        return "not_completed", False
    v = a["verdict"]
    if v == "DENIED" or (v == "ESCALATED" and p.get("approval") == "rejected"):
        return "denied", False
    return {"INCOMPLETE": "incomplete", "ESCALATED": "escalated", "AUTHORIZED": "authorized"}[v], False


def decide(policies, fail_open_when_unavailable=False):
    observed = sorted(p["policy"] for p in policies if p["mode"] == "observe")
    enforced = [p for p in policies if p["mode"] == "enforce"]
    out = {"observed": observed, "fail_open_used": [], "consume": []}
    if not policies:
        return {"runs": True, "decided_by": "not_governed", **out}
    if not enforced:
        return {"runs": True, "decided_by": "observe", **out}
    cats = []
    for p in enforced:
        c, fo = _category(p, fail_open_when_unavailable)
        cats.append((p, c))
        if fo:
            out["fail_open_used"].append(p["policy"])
    out["fail_open_used"].sort()
    decided = min((c for _, c in cats), key=RANK.get)
    if decided in ("denied", "not_completed", "incomplete"):
        return {"runs": False, "decided_by": decided, **out}
    if decided == "escalated":
        esc = [p for p, c in cats if c == "escalated"]
        if all(p.get("approval") == "usable" for p in esc):
            return {"runs": True, "decided_by": decided, **out, "consume": sorted(p["policy"] for p in esc)}
        return {"runs": False, "decided_by": decided, **out}
    return {"runs": True, "decided_by": "authorized", **out}


def effective_setup(computer, user, user_overrides=None):
    eff = {}
    for name, s in (user or {}).get("policies", {}).items():
        eff[name] = {"binding": s["binding"], "service": s["service"], "from": "user"}
    for name, s in (computer or {}).get("policies", {}).items():
        eff[name] = {"binding": s["binding"], "service": s["service"], "from": "computer"}
    return eff
