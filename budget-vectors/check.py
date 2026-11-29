"""Run the NOMOS-SPEC-016 budget vectors against the Python reference (python/nomosprotocol/budgets.py).

    python budget-vectors/check.py budget-vectors/vectors.json
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
from nomosprotocol import budgets as B  # noqa: E402

v = json.load(open(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "vectors.json")))
failed = 0


def check(group, name, actual, expected):
    global failed
    if actual == expected:
        print(f"PASS {group}/{name}")
    else:
        failed += 1
        print(f"FAIL {group}/{name}\n  expected {json.dumps(expected)}\n  actual   {json.dumps(actual)}")


for c in v["periods"]:
    check("periods", c["name"], B.period_of(B.instant(c["at"]), c["period"]), c["expected"])

for c in v["validity"]:
    if "declaration" in c:
        r = B.validate_declaration(c["declaration"], c["relying_party"])
    else:
        r = B.validate_budgets(c["budgets"], c["inputs"], c["authority_budgets"], c["relying_party"])
    check("validity", c["name"], r is None, c["expected"]["valid"])

for c in v["identity"]:
    check("identity", c["name"], B.identity(c["declaration"]), c["expected"])

for c in v["derive"]:
    try:
        s, a = B.derive(c["declaration"], c["action"])
        got = {"scope": s, "amount": a}
    except B.Refusal as r:
        got = r.as_dict()
    check("derive", c["name"], got, c["expected"])

for c in v["digests"]:
    s = c["state"]
    check("digests", c["name"], B.state_digest(s["budget"], s["scope"], s["period"], s["limit"], s["consumed"], s["held"], s["version"]), c["expected"])

for c in v["facts"]:
    l = c["ledger"]
    check("facts", c["name"], B.facts_for({"facts": c["facts"]}, l["limit"], l["consumed"], l["held"], c["inputs"]), c["expected"])

for seq in v["sequences"]:
    book = B.Book([B.Budget(b["budget"], b["declaration"], b["authority"]) for b in seq["budgets"]])
    for i, st in enumerate(seq["steps"]):
        now = B.instant(st["at"])
        try:
            op = st["op"]
            if op == "commit":
                got = book.commit(st["act"], now)
            elif op == "reserve":
                got = book.reserve(st["act"], now, st["ttl_seconds"] * 1000, st.get("expected_state_digest"))
            elif op == "settle":
                got = book.settle(st["hold"], now, st.get("reference"), st.get("revoked", False))
            elif op == "release":
                got = book.release(st["hold"], now)
            elif op == "reverse":
                got = book.reverse(st["entry"], now)
            elif op == "set_limit":
                got = book.set_limit(st["budget"], st["limit"], now)
            elif op == "redeclare":
                b = book.budget(st["budget"])
                b.declaration, b.limit = st["declaration"], st["declaration"]["limit"]
                got = {"outcome": "redeclared"}
            elif op == "facts":
                got = {"outcome": "facts", "facts": book.facts(st["act"], now, st["inputs"])}
            else:
                raise ValueError(op)
        except B.Refusal as r:
            got = {"outcome": "refused", **r.as_dict()}
        check("sequences", f"{seq['name']}#{i + 1}:{st['op']}", got, st["expected"])
    final = [l.state() for _, l in sorted(book.ledgers.items(), key=lambda kv: tuple(x.encode() for x in kv[0]))]
    check("sequences", f"{seq['name']}#final", final, seq["final"])

total = sum(len(v[g]) for g in ("periods", "validity", "identity", "derive", "digests", "facts")) + sum(len(s["steps"]) + 1 for s in v["sequences"])
print(f"\n{total - failed}/{total} passed")
sys.exit(1 if failed else 0)
