# NOMOS-SPEC-001 Amendment 2.6.0: Budgets Across Acts

**Status:** Draft (proposed amendment)
**Version:** 2.6.0 (amends 2.5.0)
**Proposed:** 2026-11-29
**Authors:** Safehaven AI Corp. / NOMOS Protocol Working Group
**Uses:** NOMOS-SPEC-016 0.1.0

---

## Abstract

§3.7 lists `budget` among the constraint types and says constraints "MUST be enforced on every
execution". For a limit on one execution ("no single payment above AED 50,000") that is true and
achievable: the constraint is a condition over the facts of that execution. For a limit across
executions ("no more than AED 20,000 per supplier per year") it is not: a constraint can only read
the facts it is given, so the running total must arrive as a fact, and an evaluator that sees one
execution cannot verify a total its caller states. §3.7 does not distinguish the two, so an
artifact could declare a cumulative limit that every stateless runtime would "enforce" against
whatever total the caller chose to report. The repository disclosed this gap on 2026-09-14.

This amendment separates them. A constraint, of any type, is a condition over one execution.
A limit across executions is declared in a new member, `governance.budgets`, whose meaning,
derivation, periods and enforcement are NOMOS-SPEC-016's, and which only a system that commits the
executions can enforce.

## Change to §3.7 (normative)

Add `budgets` to the `governance` object:

```json
{
  "constraints": [ ... ],
  "escalations": [ ... ],
  "roles": [ ... ],
  "compliance": { ... },
  "budgets": [
    { "id": "supplier_annual", "applies_to": ["payment.create"],
      "unit": { "kind": "money", "currency": "AED", "minor_units": 2 }, "limit": 2000000,
      "period": { "kind": "year", "time_zone": "Asia/Dubai" }, "scope": { "from": "action.subject" },
      "amount": { "from": "action.params.amount", "currency_from": "action.params.currency" },
      "facts": { "remaining": "supplier_budget_remaining" },
      "source": { "document": "Procurement Policy 2026", "section": "4.2",
                  "text": "Payments to a single supplier shall not exceed AED 20,000 in a calendar year." } }
  ]
}
```

and replace the paragraph after the example with:

> All four of `constraints`, `escalations`, `roles` and `compliance` are REQUIRED (`constraints`,
> `escalations` and `roles` MAY be empty arrays). `budgets` is OPTIONAL.
>
> **A constraint is a condition over one execution.** Its `rule` reads only the facts of that
> execution, and constraints MUST be enforced on every execution, independent of `logic.decisions`
> evaluation. A constraint of type `budget` limits one execution (a single amount, a single
> quantity).
>
> **A limit across executions is a budget**, declared in `budgets` as NOMOS-SPEC-016 §3.1 defines.
> An artifact MUST NOT express a limit across executions as a constraint or rule over a running
> total supplied by the caller (`source` `presenter` or `action`). A running total that a rule
> reads is a fact the relying party supplies from its own ledger, `source` `relying_party`,
> named in the budget's `facts` (NOMOS-SPEC-016 §6).
>
> **Who enforces a budget.** Only a system that commits the executions can enforce a budget, and
> it does so as NOMOS-SPEC-016 §7 requires. A runtime that evaluates an execution without
> committing it MUST NOT represent a budget as enforced. When it returns a decision for an action
> type a budget applies to, it SHOULD say that the budget is enforced where the action is committed.

## Change to §3.5 `data_contract` (normative)

Add:

> A fact a budget's `facts` names MUST be declared here with `"source": "relying_party"` and
> `"type": "number"` (NOMOS-SPEC-016 §3.3).

## Sealing (normative)

A sealing tool MUST refuse to seal an artifact whose `governance.budgets` is invalid under
NOMOS-SPEC-016 §3.3. Budgets are part of the sealed payload: the seal covers them like every other
member of `governance`.

## Compatibility

Additive. `governance` has never forbidden members it does not list, so an artifact carrying
`budgets` verifies under every existing verifier, and an artifact without it means what it meant.
A verifier that does not implement NOMOS-SPEC-016 evaluates the artifact's rules as before and
enforces nothing across acts, which is exactly what it could do before: the amendment removes a
false claim, not a capability.

An artifact sealed before this amendment that expresses a cumulative limit as a rule over a caller's
total keeps its meaning, and its limit remains as weak as its caller is honest. Its publisher should
seal a new version that declares the limit as a budget.

## Changelog

- **2.6.0** (2026-11-29): `governance.budgets`; constraints are conditions over one execution;
  limits across executions are budgets, enforced where executions are committed.
