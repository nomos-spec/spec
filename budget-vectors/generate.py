"""Generate budget-vectors/vectors.json (NOMOS-SPEC-016 0.1.0) from the Python reference.

    python budget-vectors/generate.py > budget-vectors/vectors.json

Deterministic: the same reference produces the same bytes (CI compares them).
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
from nomosprotocol import budgets as B  # noqa: E402

AED = {"kind": "money", "currency": "AED", "minor_units": 2}


def decl(**over):
    d = {"id": "supplier_annual", "applies_to": ["payment.create"], "unit": AED, "limit": 2_000_000,
         "period": {"kind": "year", "time_zone": "Asia/Dubai"}, "scope": {"from": "action.subject"},
         "amount": {"from": "action.params.amount", "currency_from": "action.params.currency"}}
    d.update(over)
    return {k: v for k, v in d.items() if v is not None}


# ── §4 periods ──────────────────────────────────────────────────────────────────────────────────
PERIODS = [
    ("utc_year", "2026-06-01T12:00:00.000Z", "year", "UTC", "a fixed zone"),
    ("dubai_year_mid", "2026-11-29T10:00:00.000Z", "year", "Asia/Dubai", "UTC+4, no daylight saving"),
    ("dubai_year_last_ms", "2026-12-31T19:59:59.999Z", "year", "Asia/Dubai", "the last millisecond of 2026 in Dubai"),
    ("dubai_year_first_ms", "2026-12-31T20:00:00.000Z", "year", "Asia/Dubai", "the first millisecond of 2027 in Dubai, still 2026 in UTC"),
    ("doha_month", "2026-02-28T21:00:00.000Z", "month", "Asia/Qatar", "midnight 1 March in Doha"),
    ("doha_day", "2026-11-29T20:59:59.999Z", "day", "Asia/Qatar", "one millisecond before midnight in Doha"),
    ("kathmandu_quarter", "2026-05-15T00:00:00.000Z", "quarter", "Asia/Kathmandu", "a quarter-hour offset (+05:45)"),
    ("kathmandu_quarter_boundary", "2026-06-30T18:15:00.000Z", "quarter", "Asia/Kathmandu", "the first instant of Q3 in Kathmandu"),
    ("leap_day", "2028-02-29T12:00:00.000Z", "day", "UTC", "29 February"),
    ("leap_quarter", "2028-01-15T00:00:00.000Z", "quarter", "UTC", "Q1 of a leap year"),
    ("new_york_spring_day", "2026-03-08T12:00:00.000Z", "day", "America/New_York", "a 23-hour day: the clocks move at 02:00"),
    ("new_york_fall_day", "2026-11-01T12:00:00.000Z", "day", "America/New_York", "a 25-hour day"),
    ("london_month_dst", "2026-03-31T23:30:00.000Z", "month", "Europe/London", "already April in London (BST)"),
    ("lord_howe_day", "2026-10-04T12:00:00.000Z", "day", "Australia/Lord_Howe", "a 23½-hour day: daylight saving moves the clocks 30 minutes"),
    ("santiago_midnight_gap", "2023-09-03T12:00:00.000Z", "day", "America/Santiago", "local 00:00 never occurs: the day starts at the transition"),
    ("santiago_before_gap", "2023-09-03T03:59:59.999Z", "day", "America/Santiago", "the last instant of 2 September"),
    ("havana_midnight_twice", "2023-11-05T12:00:00.000Z", "day", "America/Havana", "local 00:00 occurs twice: the day starts at the earlier"),
    ("sao_paulo_back_at_midnight", "2018-02-18T02:30:00.000Z", "day", "America/Sao_Paulo", "the clocks went back at local midnight: at the transition the new offset applies, so 00:00 of 18 February never occurred at the old one, and 17 February lasted 25 hours"),
    ("apia_skipped_day", "2011-12-30T10:00:00.000Z", "day", "Pacific/Apia", "30 December 2011 never happened in Samoa"),
    ("apia_short_month", "2011-12-29T10:00:00.000Z", "month", "Pacific/Apia", "a month that lost a day"),
    ("none", "2026-11-29T10:00:00.000Z", "none", None, "a budget that never starts again"),
]


def periods():
    out = []
    for name, at, kind, tz, why in PERIODS:
        p = {"kind": kind} if kind == "none" else {"kind": kind, "time_zone": tz}
        out.append({"name": name, "at": at, "period": p, "expected": B.period_of(B.instant(at), p), "why": why})
    return out


# ── §3.3 validity ───────────────────────────────────────────────────────────────────────────────
def validity():
    count = {"id": "approvals_monthly", "applies_to": ["loan.approve"], "unit": {"kind": "count"}, "limit": 100,
             "period": {"kind": "month", "time_zone": "Asia/Dubai"}, "scope": {"fixed": "all"}}
    cases = [
        ("money_minimal", decl(), False, "the money declaration of §3.1"),
        ("count_minimal", count, False, "a count budget: each act counts 1"),
        ("count_each", {**count, "amount": {"each": 3}}, False, "each act counts 3"),
        ("count_from_path", {**count, "amount": {"from": "action.params.units"}}, False, "each act counts what it says"),
        ("advisory_with_facts", decl(enforcement="advisory", facts={"remaining": "budget_remaining"}), False, "an advisory budget that informs a rule"),
        ("with_source", decl(source={"document": "Procurement Policy 2026", "section": "4.2", "text": "Payments to a single supplier shall not exceed AED 20,000 in a calendar year."}), False, "where the limit is written"),
        ("none_period", decl(period={"kind": "none"}), False, "a budget that never starts again"),
        ("bad_id", decl(id="Supplier Annual"), False, "ids are lower case without spaces"),
        ("empty_applies_to", decl(applies_to=[]), False, "it must count something"),
        ("duplicate_applies_to", decl(applies_to=["payment.create", "payment.create"]), False, "distinct action types"),
        ("lowercase_currency", decl(unit={"kind": "money", "currency": "aed", "minor_units": 2}), False, "ISO 4217 codes are upper case"),
        ("minor_units_too_many", decl(unit={"kind": "money", "currency": "AED", "minor_units": 5}), False, "at most 4 minor units"),
        ("fractional_limit", decl(limit=20000.5), False, "limits are whole minor units"),
        ("negative_limit", decl(limit=-1), False, "limits are not negative"),
        ("limit_above_safe", decl(limit=2 ** 53), False, "limits are safe integers"),
        ("unknown_period", decl(period={"kind": "week", "time_zone": "Asia/Dubai"}), False, "weeks are not a period of this version"),
        ("missing_time_zone", decl(period={"kind": "year"}), False, "a calendar period needs its time zone"),
        ("none_with_time_zone", decl(period={"kind": "none", "time_zone": "Asia/Dubai"}), False, "none has no time zone"),
        ("unknown_time_zone", decl(period={"kind": "year", "time_zone": "Asia/Atlantis"}), False, "not in the tz database"),
        ("time_zone_wrong_case", decl(period={"kind": "year", "time_zone": "asia/dubai"}), False, "names are spelled exactly as the tz database spells them"),
        ("scope_bad_path", decl(scope={"from": "subject"}), False, "paths start at action"),
        ("scope_outside_action", decl(scope={"from": "act.relying_party"}), False, "nothing outside the action selects a scope"),
        ("scope_empty_fixed", decl(scope={"fixed": ""}), False, "a fixed scope is non-empty"),
        ("scope_both", decl(scope={"from": "action.subject", "fixed": "all"}), False, "from or fixed, not both"),
        ("money_each", decl(amount={"each": 1}), False, "a money budget reads its amount from the action"),
        ("money_bad_currency_path", decl(amount={"from": "action.params.amount", "currency_from": "currency"}), False, "currency_from is a path"),
        ("bad_enforcement", decl(enforcement="soft"), False, "hard or advisory"),
        ("facts_unknown_key", decl(facts={"spent": "x"}), False, "only consumed_before, remaining and limit"),
        ("facts_same_name_twice", decl(facts={"remaining": "x", "limit": "x"}), False, "one name per fact"),
        ("unknown_member", decl(rolling=True), False, "a member this version does not know is refused, never ignored"),
        ("unknown_member_nested", decl(unit={"kind": "money", "currency": "AED", "minor_units": 2, "rate": 1}), False, "at any level"),
        ("authorities_not_allowed_for_authority", decl(authorities=["pub_x"]), False, "only a relying party's budget names authorities"),
        ("authorities_for_relying_party", decl(authorities=["pub_procurement_v3"]), True, "a relying party's budget may"),
    ]
    v = lambda r: {"valid": r is None, **({"reason": r} if r else {})}
    out = [{"name": n, "declaration": d, "relying_party": rp, "expected": v(B.validate_declaration(d, rp)), "why": w} for n, d, rp, w in cases]
    inputs = {"amount": {"source": "action", "type": "number"}, "budget_remaining": {"source": "relying_party", "type": "number"},
              "spend_ytd": {"source": "presenter", "type": "number"}}
    sets = [
        ("set_valid", [decl(facts={"remaining": "budget_remaining"})], inputs, None, False, "a fact the artifact declares from relying_party"),
        ("set_duplicate_id", [decl(), decl(limit=10)], None, None, False, "ids are unique per declarer"),
        ("set_fact_collision", [decl(facts={"remaining": "budget_remaining"}), decl(id="org_monthly", scope={"fixed": "all"}, facts={"remaining": "budget_remaining"})], None, None, False, "two budgets over the same acts cannot supply one fact"),
        ("set_no_collision_disjoint", [decl(facts={"remaining": "budget_remaining"}), decl(id="refund_annual", applies_to=["refund.create"], facts={"remaining": "budget_remaining"})], None, None, False, "budgets over different action types may reuse a name"),
        ("set_fact_not_declared", [decl(facts={"remaining": "supplier_remaining"})], inputs, None, False, "the artifact must declare the fact"),
        ("set_fact_wrong_source", [decl(facts={"consumed_before": "spend_ytd"})], inputs, None, False, "a running total the presenter states is not the ledger's"),
        ("rp_set_takes_authority_name", [decl(id="daily", facts={"remaining": "budget_remaining"})], None, [decl(facts={"remaining": "budget_remaining"})], True, "a relying party cannot supply a fact an authority budget supplies"),
    ]
    for n, s, inp, ab, rp, w in sets:
        out.append({"name": n, "budgets": s, "inputs": inp, "authority_budgets": ab, "relying_party": rp,
                    "expected": v(B.validate_budgets(s, inp, ab, rp)), "why": w})
    return out


# ── §3.4 identity ───────────────────────────────────────────────────────────────────────────────
def identities():
    base = decl()
    cases = [
        ("money", base, "unit, period, scope and amount, defaults applied"),
        ("money_currency_from_default", decl(amount={"from": "action.params.amount"}), "the same identity as stating the default"),
        ("limit_change_same_identity", decl(limit=3_000_000, enforcement="advisory", facts={"remaining": "r"}), "limit, enforcement and facts do not change identity"),
        ("period_change", decl(period={"kind": "month", "time_zone": "Asia/Dubai"}), "a different period is a different budget"),
        ("count_default_each", {"id": "c", "applies_to": ["a"], "unit": {"kind": "count"}, "limit": 5, "period": {"kind": "none"}, "scope": {"fixed": "all"}}, "a count budget counts 1 each by default"),
        ("count_each_1", {"id": "c", "applies_to": ["a"], "unit": {"kind": "count"}, "limit": 5, "period": {"kind": "none"}, "scope": {"fixed": "all"}, "amount": {"each": 1}}, "the same identity as stating it"),
    ]
    return [{"name": n, "declaration": d, "expected": B.identity(d), "why": w} for n, d, w in cases]


# ── §5 derivation ───────────────────────────────────────────────────────────────────────────────
def derivations():
    count = {"id": "c", "applies_to": ["loan.approve"], "unit": {"kind": "count"}, "limit": 100, "period": {"kind": "none"}, "scope": {"from": "action.params.branch"}}
    pay = lambda **p: {"type": "payment.create", "subject": "SUP-1182", "params": {"amount": 450000, "currency": "AED", **p}}
    cases = [
        ("subject_and_amount", decl(), pay(), "scope from the subject, amount in fils"),
        ("integer_scope", decl(scope={"from": "action.params.supplier_id"}), pay(supplier_id=1182), "an integer scope is written in decimal"),
        ("zero_scope", decl(scope={"from": "action.params.supplier_id"}), pay(supplier_id=0), "zero is 0"),
        ("nested_path", decl(scope={"from": "action.params.payee.id"}), pay(payee={"id": "SUP-9"}), "one object level per segment"),
        ("fixed_scope", decl(scope={"fixed": "all"}), pay(), "a fixed scope ignores the action"),
        ("zero_amount", decl(), pay(amount=0), "zero counts nothing, and is allowed"),
        ("count_each_default", count, {"type": "loan.approve", "params": {"branch": "DXB-01"}}, "each approval counts 1"),
        ("missing_subject", decl(), {"type": "payment.create", "params": {"amount": 1, "currency": "AED"}}, "no subject, no scope"),
        ("empty_subject", decl(), {**pay(), "subject": ""}, "an empty scope cannot be counted"),
        ("float_scope", decl(scope={"from": "action.params.supplier_id"}), pay(supplier_id=11.5), "a fractional scope is not a scope"),
        ("bool_scope", decl(scope={"from": "action.params.flag"}), pay(flag=True), "true is not a scope"),
        ("array_path_not_traversed", decl(scope={"from": "action.params.payees.id"}), pay(payees=[{"id": "SUP-1"}]), "arrays are not traversed"),
        ("own_members_only", decl(scope={"from": "action.params.constructor"}), pay(), "only the object's own members: nothing inherited is a value"),
        ("missing_amount", decl(), {"type": "payment.create", "subject": "SUP-1182", "params": {"currency": "AED"}}, "an act with no amount cannot be counted"),
        ("fractional_amount", decl(), pay(amount=4500.5), "amounts are whole minor units"),
        ("negative_amount", decl(), pay(amount=-1), "an act cannot add room"),
        ("string_amount", decl(), pay(amount="450000"), "a string is not an amount"),
        ("amount_above_safe", decl(), pay(amount=2 ** 53), "amounts are safe integers"),
        ("currency_mismatch", decl(), pay(currency="USD"), "never counted in another currency"),
        ("currency_missing", decl(), {"type": "payment.create", "subject": "SUP-1182", "params": {"amount": 1}}, "a money act must say its currency"),
        ("currency_lowercase", decl(), pay(currency="aed"), "currency codes compare exactly"),
        ("scope_before_amount", decl(), {"type": "payment.create", "params": {"amount": -5, "currency": "USD"}}, "scope is checked first"),
        ("amount_before_currency", decl(), pay(amount=-5, currency="USD"), "then amount, then currency"),
    ]
    out = []
    for n, d, a, w in cases:
        try:
            s, amt = B.derive(d, a)
            exp = {"scope": s, "amount": amt}
        except B.Refusal as r:
            exp = r.as_dict()
        out.append({"name": n, "declaration": d, "action": a, "expected": exp, "why": w})
    return out


# ── §2.3 digests and §6 facts ───────────────────────────────────────────────────────────────────
def digests():
    cases = [("fresh", ("pub_procurement_v3#supplier_annual", "SUP-1182", "2026", 2_000_000, 0, 0, 0)),
             ("in_use", ("pub_procurement_v3#supplier_annual", "SUP-1182", "2026", 2_000_000, 1_430_000, 450_000, 7)),
             ("rp_none", ("rp:approvals", "all", "all", 100, 99, 0, 99))]
    out = []
    for n, (b, s, p, l, c, h, v) in cases:
        state = {"budget": b, "scope": s, "period": p, "limit": l, "consumed": c, "held": h, "version": v}
        out.append({"name": n, "state": state, "expected": B.state_digest(b, s, p, l, c, h, v)})
    return out


def facts():
    inputs = {"budget_remaining": {"source": "relying_party", "type": "number"}, "spend_ytd": {"source": "relying_party", "type": "number"},
              "budget_cap": {"source": "relying_party", "type": "number"}, "claimed_total": {"source": "presenter", "type": "number"}}
    all3 = {"remaining": "budget_remaining", "consumed_before": "spend_ytd", "limit": "budget_cap"}
    cases = [
        ("all_three", all3, 2_000_000, 1_430_000, 450_000, inputs, "remaining counts holds"),
        ("over_limit_advisory", all3, 100, 150, 0, inputs, "remaining never goes below zero"),
        ("only_declared_names", {"remaining": "budget_remaining", "consumed_before": "claimed_total"}, 2_000_000, 10, 0, inputs, "a name the artifact expects from someone else is not supplied"),
        ("none_declared", {"remaining": "budget_remaining"}, 2_000_000, 10, 0, {}, "nothing supplied unless declared"),
    ]
    return [{"name": n, "facts": f, "ledger": {"limit": l, "consumed": c, "held": h}, "inputs": inp,
             "expected": B.facts_for({"facts": f}, l, c, h, inp), "why": w} for n, f, l, c, h, inp, w in cases]


# ── §7 to §9 ledger sequences ───────────────────────────────────────────────────────────────────
def act(n, amount=450000, subject="SUP-1182", type_="payment.create", currency="AED", authorities=("pub_procurement_v3",), **params):
    return {"act_id": f"act-{n}", "act_digest": f"sha256:{n:0>64}", "nonce": f"nonce-{n}", "authorities": list(authorities),
            "action": {"type": type_, "subject": subject, "params": {"amount": amount, "currency": currency, **params}}}


def run(budgets, steps):
    book = B.Book([B.Budget(k, d, a) for k, d, a in budgets])
    out = []
    for s in steps:
        op, now = s["op"], B.instant(s["at"])
        try:
            if op == "commit":
                res = book.commit(s["act"], now)
            elif op == "reserve":
                res = book.reserve(s["act"], now, s["ttl_seconds"] * 1000, s.get("expected_state_digest"))
            elif op == "settle":
                res = book.settle(s["hold"], now, s.get("reference"), s.get("revoked", False))
            elif op == "release":
                res = book.release(s["hold"], now)
            elif op == "reverse":
                res = book.reverse(s["entry"], now)
            elif op == "set_limit":
                res = book.set_limit(s["budget"], s["limit"], now)
            elif op == "redeclare":
                b = book.budget(s["budget"])
                b.declaration, b.limit = s["declaration"], s["declaration"]["limit"]
                res = {"outcome": "redeclared"}
            elif op == "facts":
                res = {"outcome": "facts", "facts": book.facts(s["act"], now, s["inputs"])}
            else:
                raise ValueError(op)
        except B.Refusal as r:
            res = {"outcome": "refused", **r.as_dict()}
        out.append({**s, "expected": res})
    final = [l.state() for _, l in sorted(book.ledgers.items(), key=lambda kv: tuple(x.encode() for x in kv[0]))]
    return out, final


def sequences():
    sup = ("pub_procurement_v3#supplier_annual", decl(facts={"remaining": "budget_remaining"}), "pub_procurement_v3")
    org_month = ("pub_procurement_v3#org_monthly", decl(id="org_monthly", limit=1_000_000, period={"kind": "month", "time_zone": "Asia/Dubai"}, scope={"fixed": "all"}), "pub_procurement_v3")
    soft = ("pub_procurement_v3#supplier_soft", decl(id="supplier_soft", limit=1_000_000, enforcement="advisory", facts={"remaining": "soft_remaining"}), "pub_procurement_v3")
    rp_cap = ("rp:supplier_cap", decl(id="supplier_cap", facts=None), None)
    rp_daily = ("rp:payments_daily", decl(id="payments_daily", limit=500_000, period={"kind": "day", "time_zone": "Asia/Dubai"}, scope={"fixed": "all"}), None)
    count = ("rp:approvals", {"id": "approvals", "applies_to": ["loan.approve"], "unit": {"kind": "count"}, "limit": 2, "period": {"kind": "none"}, "scope": {"fixed": "all"}}, None)
    inputs = {"budget_remaining": {"source": "relying_party", "type": "number"}, "soft_remaining": {"source": "relying_party", "type": "number"}}
    T = "2026-11-29T10:00:00.000Z"
    seqs = [
        ("fits_then_exhausted", "two acts fit; the third does not, and changes nothing", [sup], [
            {"op": "commit", "at": T, "act": act(1, 1_200_000)},
            {"op": "commit", "at": T, "act": act(2, 700_000)},
            {"op": "commit", "at": T, "act": act(3, 100_001)},
            {"op": "commit", "at": T, "act": act(4, 100_000)},
        ]),
        ("scopes_are_separate", "another supplier has its own room", [sup], [
            {"op": "commit", "at": T, "act": act(1, 2_000_000)},
            {"op": "commit", "at": T, "act": act(2, 2_000_000, subject="SUP-2")},
            {"op": "commit", "at": T, "act": act(3, 1, subject="SUP-1182")},
        ]),
        ("period_by_relying_party_clock", "the commit time chooses the period: 2026 is full, 2027 in Dubai begins at 20:00 UTC on 31 December", [sup], [
            {"op": "commit", "at": "2026-06-01T08:00:00.000Z", "act": act(1, 2_000_000)},
            {"op": "commit", "at": "2026-12-31T19:59:59.999Z", "act": act(2, 1)},
            {"op": "commit", "at": "2026-12-31T20:00:00.000Z", "act": act(3, 1)},
        ]),
        ("several_budgets_all_or_nothing", "the act fits the supplier budget but not the monthly one: neither is charged", [sup, org_month], [
            {"op": "commit", "at": T, "act": act(1, 900_000, subject="SUP-1")},
            {"op": "commit", "at": T, "act": act(2, 200_000, subject="SUP-2")},
            {"op": "commit", "at": T, "act": act(3, 100_000, subject="SUP-3")},
        ]),
        ("authority_and_relying_party", "an authority budget and a relying party's stricter daily one", [sup, rp_daily], [
            {"op": "commit", "at": T, "act": act(1, 500_000)},
            {"op": "commit", "at": T, "act": act(2, 1)},
            {"op": "commit", "at": "2026-11-29T20:00:00.000Z", "act": act(3, 400_000)},
        ]),
        ("advisory_never_refuses", "an advisory budget counts past its limit; the hard one still binds", [sup, soft], [
            {"op": "commit", "at": T, "act": act(1, 900_000)},
            {"op": "facts", "at": T, "act": act(2, 300_000), "inputs": inputs},
            {"op": "commit", "at": T, "act": act(2, 300_000)},
            {"op": "facts", "at": T, "act": act(3, 1), "inputs": inputs},
            {"op": "commit", "at": T, "act": act(3, 900_000)},
        ]),
        ("not_applicable", "other action types and other authorities are not counted", [sup], [
            {"op": "commit", "at": T, "act": act(1, 2_000_000, type_="refund.create")},
            {"op": "commit", "at": T, "act": act(2, 2_000_000, authorities=("pub_other",))},
            {"op": "commit", "at": T, "act": act(3, 2_000_000)},
        ]),
        ("refusals_change_nothing", "derivation refusals, in order, and a replay", [sup, org_month], [
            {"op": "commit", "at": T, "act": act(1, 10, currency="USD")},
            {"op": "commit", "at": T, "act": {**act(2), "action": {"type": "payment.create", "params": {"amount": 1, "currency": "AED"}}}},
            {"op": "commit", "at": T, "act": act(3, 10)},
            {"op": "commit", "at": T, "act": act(3, 10)},
        ]),
        ("count_budget", "each approval counts 1", [count], [
            {"op": "commit", "at": T, "act": act(1, type_="loan.approve", authorities=("pub_lending_v1",))},
            {"op": "commit", "at": T, "act": act(2, type_="loan.approve", authorities=("pub_lending_v1",))},
            {"op": "commit", "at": T, "act": act(3, type_="loan.approve", authorities=("pub_lending_v1",))},
        ]),
        ("hold_settle_across_boundary", "a hold placed in 2026 settles in 2027 and charges 2026", [sup], [
            {"op": "reserve", "at": "2026-12-31T19:55:00.000Z", "act": act(1, 1_500_000), "ttl_seconds": 900},
            {"op": "commit", "at": "2026-12-31T19:56:00.000Z", "act": act(2, 600_000)},
            {"op": "settle", "at": "2026-12-31T20:05:00.000Z", "hold": "e1", "reference": "pay-1"},
            {"op": "settle", "at": "2026-12-31T20:06:00.000Z", "hold": "e1", "reference": "pay-1"},
            {"op": "commit", "at": "2026-12-31T20:07:00.000Z", "act": act(3, 2_000_000)},
        ]),
        ("hold_expires", "an expired hold frees its room and cannot be settled", [sup], [
            {"op": "reserve", "at": T, "act": act(1, 2_000_000), "ttl_seconds": 300},
            {"op": "commit", "at": "2026-11-29T10:04:59.999Z", "act": act(2, 1)},
            {"op": "commit", "at": "2026-11-29T10:05:00.000Z", "act": act(3, 1)},
            {"op": "settle", "at": "2026-11-29T10:05:01.000Z", "hold": "e1"},
        ]),
        ("refused_settle_records_nothing", "a refused settle does not record the expiry it found; the next operation does", [sup], [
            {"op": "reserve", "at": T, "act": act(1, 1_000), "ttl_seconds": 60},
            {"op": "settle", "at": "2026-11-29T10:01:00.000Z", "hold": "e1"},
            {"op": "commit", "at": "2026-11-29T10:02:00.000Z", "act": act(2, 5)},
        ]),
        ("hold_release", "a released hold frees its room; releasing again is refused", [sup], [
            {"op": "reserve", "at": T, "act": act(1, 2_000_000), "ttl_seconds": 300},
            {"op": "release", "at": T, "hold": "e1"},
            {"op": "release", "at": T, "hold": "e1"},
            {"op": "commit", "at": T, "act": act(2, 2_000_000)},
        ]),
        ("settle_edges", "a repeat settle without the reference is refused; a resolved hold's status is reported before its authority", [sup], [
            {"op": "reserve", "at": T, "act": act(1, 1_000), "ttl_seconds": 300},
            {"op": "settle", "at": T, "hold": "e1", "reference": "pay-1"},
            {"op": "settle", "at": T, "hold": "e1"},
            {"op": "settle", "at": T, "hold": "e1", "reference": "pay-2"},
            {"op": "reserve", "at": T, "act": act(2, 1_000), "ttl_seconds": 300},
            {"op": "release", "at": T, "hold": "e3"},
            {"op": "settle", "at": T, "hold": "e3", "revoked": True},
        ]),
        ("hold_revoked_authority", "settlement is refused once the authority is revoked; release still works", [sup], [
            {"op": "reserve", "at": T, "act": act(1, 1_000), "ttl_seconds": 300},
            {"op": "settle", "at": T, "hold": "e1", "revoked": True},
            {"op": "release", "at": T, "hold": "e1"},
        ]),
        ("hold_expected_state", "a reserve against a state that has moved is refused", [sup], [
            {"op": "reserve", "at": T, "act": act(1, 1_000), "ttl_seconds": 300,
             "expected_state_digest": {"pub_procurement_v3#supplier_annual": B.state_digest("pub_procurement_v3#supplier_annual", "SUP-1182", "2026", 2_000_000, 0, 0, 0)}},
            {"op": "reserve", "at": T, "act": act(2, 1_000), "ttl_seconds": 300,
             "expected_state_digest": {"pub_procurement_v3#supplier_annual": B.state_digest("pub_procurement_v3#supplier_annual", "SUP-1182", "2026", 2_000_000, 0, 0, 0)}},
        ]),
        ("reverse_once", "a reversed payment frees its room once, in its own period", [sup], [
            {"op": "commit", "at": "2026-06-01T08:00:00.000Z", "act": act(1, 2_000_000)},
            {"op": "reverse", "at": "2027-01-05T08:00:00.000Z", "entry": "e1"},
            {"op": "reverse", "at": "2027-01-05T08:00:01.000Z", "entry": "e1"},
            {"op": "commit", "at": "2027-01-05T09:00:00.000Z", "act": act(2, 2_000_000)},
        ]),
        ("limit_lowered", "a relying party lowers its own limit: no entry changes; the budget refuses until back within it", [rp_cap], [
            {"op": "commit", "at": T, "act": act(1, 1_500_000)},
            {"op": "set_limit", "at": T, "budget": "rp:supplier_cap", "limit": 1_000_000},
            {"op": "commit", "at": T, "act": act(2, 1)},
            {"op": "commit", "at": "2027-01-01T08:00:00.000Z", "act": act(3, 1_000_000)},
        ]),
        ("new_version_raises_limit", "a new version of the authority raises the limit: the facts use it at once, and the ledger records it at its next commit", [sup], [
            {"op": "commit", "at": T, "act": act(1, 2_000_000)},
            {"op": "redeclare", "at": T, "budget": "pub_procurement_v3#supplier_annual", "declaration": decl(limit=3_000_000, facts={"remaining": "budget_remaining"})},
            {"op": "facts", "at": T, "act": act(2, 1), "inputs": inputs},
            {"op": "commit", "at": T, "act": act(2, 1_000_000)},
            {"op": "commit", "at": T, "act": act(3, 1)},
        ]),
        ("advisory_overflow", "no amount may take a ledger past 2^53 - 1, even an advisory one", [("rp:counted", decl(id="counted", limit=10, enforcement="advisory", scope={"fixed": "all"}), None)], [
            {"op": "commit", "at": T, "act": act(1, 2 ** 53 - 1)},
            {"op": "commit", "at": T, "act": act(2, 1)},
            {"op": "commit", "at": T, "act": act(3, 0)},
        ]),
        ("redeclared", "an authority that changes a budget's period under the same id is refused", [sup], [
            {"op": "commit", "at": T, "act": act(1, 1_000)},
            {"op": "redeclare", "at": T, "budget": "pub_procurement_v3#supplier_annual", "declaration": decl(period={"kind": "month", "time_zone": "Asia/Dubai"})},
            {"op": "commit", "at": T, "act": act(2, 1_000)},
        ]),
        ("facts_follow_holds_and_expiry", "consumed_before counts live holds; an expired hold no longer counts", [sup], [
            {"op": "reserve", "at": T, "act": act(1, 300_000), "ttl_seconds": 300},
            {"op": "facts", "at": T, "act": act(2, 1), "inputs": inputs},
            {"op": "facts", "at": "2026-11-29T10:05:00.000Z", "act": act(2, 1), "inputs": inputs},
        ]),
    ]
    out = []
    for name, why, budgets, steps in seqs:
        st, final = run(budgets, steps)
        out.append({"name": name, "why": why,
                    "budgets": [{"budget": k, "authority": a, "declaration": d} for k, d, a in budgets],
                    "steps": st, "final": final})
    return out


doc = {
    "_readme": "NOMOS-SPEC-016 budget vectors. Each group names the section it tests. Instants are RFC 3339 UTC. "
               "In sequences, steps run in order against one relying party; entries are numbered e1, e2, ... in the order "
               "they are made (hold, consume, settle, release, expire and reverse alike), and every expected answer, "
               "including the refusals, must be reproduced exactly, as must the final ledgers. In validity, only "
               "`valid` is normative; `reason` names the first problem the reference found. Rule evaluation is not "
               "part of these vectors: every act in a sequence is taken as AUTHORIZED.",
    "spec": "NOMOS-SPEC-016 0.1.0",
    "periods": periods(),
    "validity": validity(),
    "identity": identities(),
    "derive": derivations(),
    "digests": digests(),
    "facts": facts(),
    "sequences": sequences(),
}
sys.stdout.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
