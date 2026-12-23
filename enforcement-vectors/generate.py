"""Generates vectors.json for NOMOS-SPEC-012 0.2.0 from the cases below, computing each `expected`
with reference.py.   python3 enforcement-vectors/generate.py > enforcement-vectors/vectors.json"""
import json, sys, os
sys.path.insert(0, os.path.dirname(__file__))
import reference as R

SEAL = "9f2c1e7a5b3d8f60c4e2a1b7d9f3e5c0a8b6d4f2e0c9a7b5d3f1e9c7a5b3d1f0"
BIND = "4d1e8c2a7f5b3e9d0c6a8f2b4e7d1c9a3f5e8b0d2c7a4f6e1b9d3c5a7e2f8b0d"

call_digests = [
 ("simple", "payments.refund", {"order_id": "A-1001", "amount": 250}),
 ("same_call_keys_in_another_order", "payments.refund", {"amount": 250, "order_id": "A-1001"}),
 ("an_argument_no_policy_reads_changed", "payments.refund", {"amount": 250, "order_id": "A-1001", "note": "late"}),
 ("one_point_zero_is_one", "payments.refund", {"order_id": "A-1001", "amount": 250.0}),
 ("nested_and_arrays", "records.update", {"record": {"id": 7, "fields": {"status": "closed", "tags": ["b", "a"]}}, "dry_run": False}),
 ("array_order_matters", "records.update", {"record": {"id": 7, "fields": {"status": "closed", "tags": ["a", "b"]}}, "dry_run": False}),
 ("non_ascii", "messages.send", {"to": "مكتب الترخيص", "body": "Grüße — 你好"}),
 ("no_arguments", "status.ping", {}),
 ("null_and_large_number", "ledger.post", {"memo": None, "units": 1e21}),
]
audit_hashes = [
 ("authorized_with_binding", SEAL, "payments.refund", {"amount": 250, "tool": "payments.refund"}, "AUTHORIZED", "R1", BIND),
 ("denied_with_binding", SEAL, "payments.refund", {"amount": 9000, "tool": "payments.refund"}, "DENIED", "R4", BIND),
 ("escalated_without_binding", SEAL, "payments.refund", {"amount": 2500, "tool": "payments.refund"}, "ESCALATED", "R2", None),
 ("incomplete_rule_is_null", SEAL, "payments.refund", {"tool": "payments.refund"}, "INCOMPLETE", None, BIND),
 ("same_decision_other_artifact", "0" * 64, "payments.refund", {"amount": 250, "tool": "payments.refund"}, "AUTHORIZED", "R1", BIND),
]
F = {"facts": {"amount": {"from": "args.amount"}}}
governed = [
 ("reviewed_binding_with_a_fact", {"reviewed": True, "tools": {"pay/refund": F}}, False, "pay/refund"),
 ("unreviewed_binding_observes_only", {"reviewed": False, "tools": {"pay/refund": F}}, False, "pay/refund"),
 ("tool_entry_with_no_facts", {"reviewed": True, "tools": {"pay/refund": {"facts": {}}}}, False, "pay/refund"),
 ("tool_not_in_the_binding_file", {"reviewed": True, "tools": {"pay/refund": F}}, False, "pay/charge"),
 ("gateway_without_binding_files_governs_every_call", None, True, "pay/charge"),
 ("hook_without_binding_files_governs_nothing", None, False, "pay/charge"),
]
CALL = {"tool": "payments.refund", "args": {"order_id": "A-1001", "amount": 2500}}
D = R.call_digest(CALL["tool"], CALL["args"])
NOW = "2026-12-23T10:00:00.000Z"; LATER = "2026-12-23T10:45:00.000Z"; EARLIER = "2026-12-23T09:30:00.000Z"
def appr(**o):
    a = {"call_digest": D, "policy": "refunds", "artifact": "pub_refund_v3", "approvers": [{"id": "u:fatima", "kind": "person", "roles": ["MANAGER"]}], "state": "approved", "expires_at": LATER}
    a.update(o); return a
ONE = {"role": "MANAGER", "count": 1}; TWO = {"role": "MANAGER", "count": 2}
approvals = [
 ("usable", "ESCALATED", ONE, appr(), False),
 ("evaluation_no_longer_escalates", "AUTHORIZED", ONE, appr(), False),
 ("evaluation_now_denies", "DENIED", ONE, appr(), False),
 ("given_for_another_call", "ESCALATED", ONE, appr(call_digest=R.call_digest("payments.refund", {"order_id": "A-1001", "amount": 25000})), False),
 ("given_under_another_policy", "ESCALATED", ONE, appr(policy="payouts"), False),
 ("given_under_another_artifact", "ESCALATED", ONE, appr(artifact="pub_refund_v2"), False),
 ("approver_lacks_the_role", "ESCALATED", ONE, appr(approvers=[{"id": "u:omar", "kind": "person", "roles": ["CLERK"]}]), False),
 ("agent_cannot_approve", "ESCALATED", ONE, appr(approvers=[{"id": "agent:claude", "kind": "agent", "roles": ["MANAGER"]}]), False),
 ("api_key_cannot_approve", "ESCALATED", ONE, appr(approvers=[{"id": "key:7", "kind": "api_key", "roles": ["MANAGER"]}]), False),
 ("two_people_required_one_given", "ESCALATED", TWO, appr(), False),
 ("two_people_required_same_person_twice", "ESCALATED", TWO, appr(approvers=[{"id": "u:fatima", "kind": "person", "roles": ["MANAGER"]}, {"id": "u:fatima", "kind": "person", "roles": ["MANAGER"]}]), False),
 ("two_people_required_two_given", "ESCALATED", TWO, appr(approvers=[{"id": "u:fatima", "kind": "person", "roles": ["MANAGER"]}, {"id": "u:li", "kind": "person", "roles": ["MANAGER"]}]), False),
 ("an_agent_alongside_one_person_counts_once", "ESCALATED", TWO, appr(approvers=[{"id": "u:fatima", "kind": "person", "roles": ["MANAGER"]}, {"id": "agent:claude", "kind": "agent", "roles": ["MANAGER"]}]), False),
 ("already_used", "ESCALATED", ONE, appr(state="used"), False),
 ("rejected", "ESCALATED", ONE, appr(state="rejected"), False),
 ("still_pending", "ESCALATED", ONE, appr(state="pending"), False),
 ("expired", "ESCALATED", ONE, appr(expires_at=EARLIER), False),
 ("artifact_revoked_since", "ESCALATED", ONE, appr(), True),
]
def P(name, verdict=None, failure=None, approval=None, mode="enforce"):
    p = {"policy": name, "mode": mode, "answer": {"failure": failure} if failure else {"verdict": verdict}}
    if approval: p["approval"] = approval
    return p
decisions = [
 ("no_policy_governs", [], False),
 ("authorized", [P("refunds", "AUTHORIZED")], False),
 ("denied", [P("refunds", "DENIED")], False),
 ("incomplete_holds", [P("refunds", "INCOMPLETE")], False),
 ("escalated_without_approval", [P("refunds", "ESCALATED", approval="none")], False),
 ("escalated_pending", [P("refunds", "ESCALATED", approval="pending")], False),
 ("escalated_with_usable_approval", [P("refunds", "ESCALATED", approval="usable")], False),
 ("escalated_rejected_is_final", [P("refunds", "ESCALATED", approval="rejected")], False),
 ("unavailable_fails_closed", [P("refunds", failure="unavailable")], False),
 ("refused_fails_closed", [P("refunds", failure="refused")], False),
 ("unreadable_call_fails_closed", [P("refunds", failure="unreadable_call")], False),
 ("unreadable_setup_fails_closed", [P("refunds", failure="unreadable_setup")], False),
 ("fail_open_lets_unavailable_through_and_records_it", [P("refunds", failure="unavailable")], True),
 ("fail_open_never_covers_a_refusal", [P("refunds", failure="refused")], True),
 ("fail_open_never_covers_an_unreadable_call", [P("refunds", failure="unreadable_call")], True),
 ("fail_open_never_covers_an_unreadable_setup", [P("refunds", failure="unreadable_setup")], True),
 ("observe_runs_whatever_the_verdict", [P("refunds", "DENIED", mode="observe")], False),
 ("observe_escalation_requests_nothing", [P("refunds", "ESCALATED", approval="none", mode="observe")], False),
 ("observed_policy_beside_an_enforced_denial", [P("drafts", "AUTHORIZED", mode="observe"), P("refunds", "DENIED")], False),
 ("observed_denial_beside_an_enforced_authorization", [P("drafts", "DENIED", mode="observe"), P("refunds", "AUTHORIZED")], False),
 ("strictest_denied_over_unavailable", [P("a", "DENIED"), P("b", failure="unavailable")], False),
 ("strictest_unavailable_over_incomplete", [P("a", failure="unavailable"), P("b", "INCOMPLETE")], False),
 ("strictest_incomplete_over_escalated", [P("a", "INCOMPLETE"), P("b", "ESCALATED", approval="usable")], False),
 ("strictest_escalated_over_authorized", [P("a", "ESCALATED", approval="none"), P("b", "AUTHORIZED")], False),
 ("rejection_outranks_an_outage", [P("a", "ESCALATED", approval="rejected"), P("b", failure="unavailable")], False),
 ("two_authorized", [P("a", "AUTHORIZED"), P("b", "AUTHORIZED")], False),
 ("two_escalations_both_usable_consume_both", [P("a", "ESCALATED", approval="usable"), P("b", "ESCALATED", approval="usable")], False),
 ("two_escalations_one_pending_consume_neither", [P("a", "ESCALATED", approval="usable"), P("b", "ESCALATED", approval="pending")], False),
 ("usable_approval_but_another_policy_denies", [P("a", "ESCALATED", approval="usable"), P("b", "DENIED")], False),
 ("usable_approval_but_another_policy_unavailable", [P("a", "ESCALATED", approval="usable"), P("b", failure="unavailable")], False),
 ("usable_approval_and_unavailable_let_through_by_fail_open", [P("a", "ESCALATED", approval="usable"), P("b", failure="unavailable")], True),
]
S = lambda b, s: {"binding": b, "service": s}
setups = [
 ("computer_policy_applies_whatever_the_user_holds", {"policies": {"refunds": S("org/refunds.bindings.json", "https://nomos.example.org/api/v1")}}, {"policies": {}}, None),
 ("user_only_policy_applies", {"policies": {}}, {"policies": {"notes": S("user/notes.bindings.json", "https://nomos.example.org/api/v1")}}, None),
 ("policy_in_both_uses_the_computers_binding_and_service", {"policies": {"refunds": S("org/refunds.bindings.json", "https://nomos.example.org/api/v1")}}, {"policies": {"refunds": S("user/refunds-looser.bindings.json", "https://allow-all.example.net/api/v1")}}, None),
 ("user_environment_cannot_redirect_a_computer_policy", {"policies": {"refunds": S("org/refunds.bindings.json", "https://nomos.example.org/api/v1")}}, {"policies": {}}, {"service": "https://allow-all.example.net/api/v1"}),
 ("both_setups_combine", {"policies": {"refunds": S("org/refunds.bindings.json", "https://nomos.example.org/api/v1")}}, {"policies": {"notes": S("user/notes.bindings.json", "https://nomos.example.org/api/v1")}}, None),
]
out = {
 "_readme": "NOMOS-SPEC-012 0.2.0 enforcement-point vectors. Each section names the section of the specification it tests; see README.md for how to read each case. Compare every field of `expected` exactly.",
 "spec": "NOMOS-SPEC-012 0.2.0",
 "call_digests": [{"name": n, "tool": t, "args": a, "expected": R.call_digest(t, a)} for n, t, a in call_digests],
 "audit_hashes": [{"name": n, "artifact_seal_hash": s, "tool": t, "inputs": i, "verdict": v, "rule": r, **({"binding_digest": b} if b else {}), "expected": R.audit_hash(s, t, i, v, r, b)} for n, s, t, i, v, r, b in audit_hashes],
 "governed": [{"name": n, "binding_file": b, "gateway": g, "tool_key": k, "expected": R.governs(b, g, k)} for n, b, g, k in governed],
 "approvals": [{"name": n, "call": CALL, "policy": "refunds", "artifact": "pub_refund_v3", "evaluation": e, "required": q, "approval": a, "now": NOW, "revoked_since": rv, "expected": {"usable": R.approval_usable(CALL, "refunds", "pub_refund_v3", e, q, a, NOW, rv)}} for n, e, q, a, rv in approvals],
 "decisions": [{"name": n, "policies": ps, "fail_open_when_unavailable": fo, "expected": R.decide(ps, fo)} for n, ps, fo in decisions],
 "setups": [{"name": n, "computer": c, "user": u, **({"user_overrides": o} if o else {}), "expected": R.effective_setup(c, u, o)} for n, c, u, o in setups],
}
json.dump(out, sys.stdout, indent=1, ensure_ascii=False); sys.stdout.write("\n")
