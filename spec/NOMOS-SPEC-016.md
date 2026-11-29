# NOMOS-SPEC-016: Budgets

**Status:** Draft
**Version:** 0.1.0
**Proposed:** 2026-11-29
**Authors:** Safehaven AI Corp. / NOMOS Protocol Working Group
**Uses:** NOMOS-SPEC-001 (amendment 2.6.0), NOMOS-SPEC-006, NOMOS-SPEC-007, NOMOS-SPEC-008, NOMOS-SPEC-009
**Implements:** the conserved-state direction of research note R-12

---

## Abstract

An authority answers a question about one act. Many of the limits institutions actually write are
about many acts: "no more than AED 20,000 per supplier per year", "at most 100 approvals a month".
Whether the next payment is permitted depends on every payment before it, and no evaluator that
sees one act can know that. A caller can be asked to state its running total, but then the limit
holds only as well as the caller is honest.

This specification places the running total where the acts are committed. A **budget** is
declared once: in the sealed artifact when the institution's own text states the limit, or by the
relying party for its own limits. It names the action types it counts, how much each counts, what
it is counted per (its **scope**), and the calendar **period** after which it starts again. The
relying party keeps one **ledger** per budget, scope and period. It derives the scope and the
amount from the verified action, chooses the period by its own clock, and charges the ledger in the
same transaction as the change (NOMOS-SPEC-008 §8). Nothing the carrier supplies selects the
budget, the scope or the period, so carrier indifference (R-19) extends to limits across acts.

A ledger also supplies facts. Rules read the remaining room the way they read any other fact
(`amount > supplier_budget_remaining`), so an authority can escalate an act that would exceed its
budget without any arithmetic in the rule language. A **hard** budget refuses an act that would
exceed it, with an outcome that tells the carrier the Act was not recorded and may be resubmitted.
An **advisory** budget counts and informs, and never refuses.

Out of scope: limits that need state no relying party holds (a total across several unrelated
relying parties), budgets denominated in more than one currency, and approval to exceed a hard
budget. §7.4 shows how an authority grants approved overruns with two budgets.

This specification remains a **Draft** until a second, independent implementation passes every
vector in [`budget-vectors/`](../budget-vectors/).

---

## 1. Terms and conventions

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are to be interpreted
as described in RFC 2119 and RFC 8174 when, and only when, they appear in capitals.

- **Budget:** a declared limit over the acts of some action types, counted per scope and period (§3).
- **Budget key:** the stable name of a budget across versions of its authority (§3.4).
- **Scope:** the value an act is counted under, such as a supplier identifier (§5.1).
- **Period:** the calendar interval after which a budget starts again (§4).
- **Ledger:** the running state of one budget for one scope and one period: `limit`, `consumed`,
  `held` and `version` (§2).
- **Entry:** one append-only record of a change to a ledger (§2.2).
- **Hold:** an amount set aside for an act that will be committed later, outside the ledger's
  transaction (§8).
- **Commit time:** the instant the relying party reads from its own clock inside the commit
  transaction (§7.1).

Amounts are JSON integers in the range 0 to 2⁵³ − 1 (the safe integers of IEEE 754 binary64). A
money amount is a count of the currency's minor units (fils, cents). Instants are written as RFC
3339 UTC timestamps with exactly three fractional digits and `Z`, for example
`2026-12-31T20:00:00.000Z`. JCS is RFC 8785. `sha256:<hex>` is the lower-case hexadecimal SHA-256
of the bytes named.

---

## 2. The ledger (normative)

### 2.1 State

A ledger is identified by the triple (budget key, scope, period key) and holds:

| Member | Meaning |
|---|---|
| `limit` | The limit in force for this ledger (§13). |
| `consumed` | The sum of the amounts committed and settled, less those reversed. |
| `held` | The sum of the amounts of holds that are neither settled, released nor expired. |
| `version` | Starts at 0 and increases by exactly 1 with every change to `limit`, `consumed` or `held`. |

A ledger that has never been written has `consumed` = `held` = `version` = 0 and the budget's
current limit. An implementation MAY create ledgers lazily; a ledger that does not yet exist and a
ledger in that initial state are indistinguishable.

Three quantities follow from the state:

- `consumed_before` = `consumed` + `held`
- `available` = max(0, `limit` − `consumed` − `held`)
- for a hard budget, an act of amount *a* **fits** when *a* ≤ `available`.

For a hard budget, `consumed` + `held` ≤ `limit` holds after every operation that increases
`consumed` or `held`. It can be exceeded only by lowering `limit` (§13); the ledger then refuses
every positive amount until it is back within its limit. For an advisory budget, `consumed` may
exceed `limit`, and `available` is then 0.

### 2.2 Entries

Every change is recorded as an entry, and entries are never modified or deleted. An entry records
its `kind`, `amount`, the instant it was made, the ledger it changed, and what authorized it:

| `kind` | Effect on the ledger |
|---|---|
| `consume` | `consumed` += amount (§7) |
| `hold` | `held` += amount (§8.1) |
| `settle` | `held` −= amount; `consumed` += amount (§8.2) |
| `release` | `held` −= amount (§8.3) |
| `expire` | `held` −= amount (§8.4) |
| `reverse` | `consumed` −= amount (§9) |

`consume` and `hold` entries record the `act_id` and `act_digest` (NOMOS-SPEC-008) of the Act
that authorized them, or, on a ledger that accepts other authorizations, a reference to that
authorization. `settle`, `release`, `expire` and `reverse` entries reference the entry they
resolve. Replaying a ledger's entries in order from the initial state MUST reproduce its state.

### 2.3 State digest

The **state digest** of a ledger is `sha256:` over the JCS serialization of

```json
{ "budget": "<budget key>", "scope": "<scope>", "period": "<period key>",
  "limit": 0, "consumed": 0, "held": 0, "version": 0 }
```

with the ledger's values. It lets a party that read a ledger state, and a party that later sees a
receipt, agree on exactly which state an act was checked against. A ledger that accepts
`expected_state_digest` from a caller (§8.1) compares it with the digest of its state after expiring stale holds and recording the limit in force (§7.1 step 3), and before applying
the caller's change.

---

## 3. Declaring a budget (normative)

### 3.1 The declaration

```json
{
  "id": "supplier_annual",
  "applies_to": ["payment.create"],
  "unit": { "kind": "money", "currency": "AED", "minor_units": 2 },
  "limit": 2000000,
  "period": { "kind": "year", "time_zone": "Asia/Dubai" },
  "scope": { "from": "action.subject" },
  "amount": { "from": "action.params.amount", "currency_from": "action.params.currency" },
  "enforcement": "hard",
  "facts": { "remaining": "supplier_budget_remaining", "consumed_before": "supplier_spend_ytd" },
  "source": { "document": "Procurement Policy 2026", "section": "4.2",
              "text": "Payments to a single supplier shall not exceed AED 20,000 in a calendar year." }
}
```

| Member | Requirement |
|---|---|
| `id` | REQUIRED. Matches `^[a-z0-9][a-z0-9_.-]{0,63}$`. Unique among the budgets of one declarer. |
| `applies_to` | REQUIRED. A non-empty array of distinct `action.type` values the budget counts. |
| `unit` | REQUIRED. `{ "kind": "money", "currency": C, "minor_units": m }`, where C is an ISO 4217 alphabetic code (`^[A-Z]{3}$`) and m an integer from 0 to 4, or `{ "kind": "count" }`. |
| `limit` | REQUIRED. An amount (§1), in minor units for money. |
| `period` | REQUIRED. `{ "kind": K, "time_zone": Z }`, K one of `year`, `quarter`, `month`, `day`, `none`, and Z an IANA time zone name spelled exactly as the tz database spells it, case included (§4). `time_zone` is REQUIRED unless K is `none`, and MUST be absent when it is. |
| `scope` | REQUIRED. `{ "from": P }`, P a path (§5.1), or `{ "fixed": S }`, S a non-empty string. |
| `amount` | REQUIRED for money: `{ "from": P, "currency_from": Q }`, P and Q paths; `currency_from` defaults to `action.params.currency`. For count: `{ "from": P }`, or `{ "each": n }` with n an amount; absent means `{ "each": 1 }`. |
| `enforcement` | OPTIONAL. `hard` (default) or `advisory`. |
| `facts` | OPTIONAL. A non-empty object mapping any of `consumed_before`, `remaining` and `limit` to the name of a fact the ledger supplies (§6): a non-empty string. No two members map the same name. |
| `source` | OPTIONAL. Where the limit is written: an object whose members `document`, `section` and `text` are each OPTIONAL and, when present, strings. |

### 3.2 Who declares

**The authority.** When the institution's own text states the limit, the artifact carries the
declaration in `governance.budgets` (NOMOS-SPEC-001 amendment 2.6.0), and its seal covers it. Every
relying party that commits an act under that authority and implements this specification MUST
apply the budget. It MUST NOT apply a higher limit than the one declared, and it MUST NOT treat a
declared hard budget as advisory.

**The relying party.** A relying party MAY apply budgets of its own, in addition. A relying-party
budget has the members of §3.1 and MAY carry `authorities`, a non-empty array of distinct `meta.artifact_id` values; it then counts only acts committed under one of those authorities.
Without `authorities` it counts every act it commits whose action type is in `applies_to`.

### 3.3 Validity

A declaration is valid only if every requirement of §3.1 holds, and:

1. for a money unit, `amount` has `from` (and `currency_from` defaults if absent), never `each`;
2. no two budgets of the same declarer share an `id`;
3. no two budgets of one declarer that can apply to the same act map the same fact name (§6), and
   no relying-party budget maps a fact name that any budget of an authority it accepts maps,
   whatever action types the two count;
4. for a budget in `governance.budgets`, every fact name it maps is declared in the artifact's
   `data_contract.inputs` with `"source": "relying_party"` and `"type": "number"`;
5. it has no member that §3.1 (and, for a relying-party budget, `authorities`) does not list, at
   any level. A member this version does not know may change what the budget means, so it is
   refused, never ignored.

A sealing tool MUST refuse to seal an artifact whose `governance.budgets` is invalid. A relying
party MUST refuse to load an invalid relying-party budget, and MUST answer an Act whose authority
carries an invalid declaration `NOT_ACCEPTED` with `reason_code` `budget_declaration_invalid`.

### 3.4 Budget keys

The budget key of a budget declared by an authority is `<meta.artifact_id>#<id>`. Versions of one
authority share `meta.artifact_id`, so a budget keeps its key, and its open ledgers keep their
consumption, when a new version is sealed. The budget key of a relying-party budget is `rp:<id>`.

The **identity** of a budget is `sha256:` over the JCS serialization of `{ "unit", "period",
"scope", "amount" }` taken from its declaration, with `amount` written in full (defaults
applied: `currency_from` present for money, `{ "each": 1 }` for a count budget without `amount`).
A declarer that changes any of these MUST give the budget a new `id`. A relying party
MUST record the identity with the budget's ledgers, and MUST answer an Act whose authority declares
an existing budget key with a different identity `NOT_ACCEPTED` with `reason_code`
`budget_redeclared`. `limit`, `enforcement`, `applies_to`, `facts` and `source` MAY change under
the same `id`.

---

## 4. Periods (normative)

A period is chosen from an instant *t* and the declaration's `period`. For `none`, every instant
is in the one period with key `all`, which has no start or end.

Otherwise, let *d* be the calendar date (proleptic Gregorian) of local time at *t* in time zone Z,
as given by the IANA time zone database. The period's key and its first date are:

| Kind | Key | First date |
|---|---|---|
| `year` | `YYYY` | YYYY-01-01 |
| `quarter` | `YYYY-Qq`, q = ⌊(month − 1) / 3⌋ + 1 | YYYY-(3q − 2)-01 |
| `month` | `YYYY-MM` | YYYY-MM-01 |
| `day` | `YYYY-MM-DD` | *d* |

Years are written with four digits and months and days with two. Instants whose local year is outside 1900 to 9999 are out of range. At the
instant of a transition, local time uses the offset that begins at that instant.

**The key decides.** Which ledger an act is charged to is decided by the key of the commit time
alone. Nothing else about the period affects any decision in this specification.

**Start and end.** A period's `starts_at` is the instant at which local time 00:00 of its first
date occurs in Z. If that local time occurs twice, it is the earlier instant. If it does not occur,
because it falls in a forward transition, it is the instant of that transition. A period's
`ends_at` is the `starts_at` of the period whose first date is the next first date of its kind
(for `day`, the next calendar date, whether or not that date occurred in Z). These are reported to people and to
carriers (§10, §11). Because the tz database contains backward transitions across midnight, an
instant inside [`starts_at`, `ends_at`) can have the key of the previous period. The key still
decides.

Time zone rules change. A relying party SHOULD keep its tz database current. The vectors use only
zones and dates whose rules have not changed since they were made.

---

## 5. What an act counts (normative)

A budget **applies** to an Act when the Act's `action.type` is in `applies_to` and either:

- the budget is declared by an authority the Act was verified under (its `authority`, and each of
  its `further_authorities` evaluated under NOMOS-SPEC-008 rev. 0.8.0); or
- it is a relying-party budget whose `authorities`, if present, include one of those.

Everything below is derived from the verified action, never from anything else in the request.

### 5.1 Paths and the scope

A path matches `^action\.(subject|params(\.[A-Za-z_][A-Za-z0-9_]*)+)$`. It names a member of the
verified `action` object, one object level per segment, by the object's own members only; arrays
are not traversed.

The scope of an act under `{ "from": P }` is the value at P: a non-empty string as it is, or an amount (§1) written in decimal without
leading zeros or exponent (`0` for zero). Any other value,
or no value, means the act cannot be counted: the relying party MUST NOT commit it, and answers
`NOT_ACCEPTED` with `reason_code` `budget_scope_invalid`. Under `{ "fixed": S }` the scope is S.

### 5.2 The amount

Under `{ "from": P }` the amount is the value at P, which MUST be an amount (§1). Under
`{ "each": n }` it is n. A money budget then reads the value at `currency_from`, which MUST be a
string equal to the budget's `currency`; the amount is in that currency's minor units. A relying
party MUST NOT convert between currencies to count an act.

Each refusal of this section carries `budget`, the budget key that could not count the act.

An act whose amount is absent or not an amount is answered `NOT_ACCEPTED` with `reason_code`
`budget_amount_invalid`. An act whose currency is absent or different is answered `NOT_ACCEPTED`
with `reason_code` `budget_currency_mismatch`. The scope is derived first, then the amount, then the currency, and the first refusal is the
answer. An act that would take `consumed` + `held` above 2⁵³ − 1 is answered `NOT_ACCEPTED` with `reason_code` `budget_amount_invalid`.

---

## 6. Facts a ledger supplies (normative)

For each applicable budget with `facts`, the relying party supplies, from the ledger of the act's
scope and period:

| `facts` member | Value |
|---|---|
| `consumed_before` | `consumed` + `held` |
| `remaining` | `available` |
| `limit` | `limit` |

each under the name the declaration maps it to, and only to the evaluation of an authority whose `data_contract` declares an input of that name
with `"source": "relying_party"` (NOMOS-SPEC-008 §7). Supplying a
name the authority does not declare from this channel is a `FACT_SOURCE_VIOLATION`, never a
silent extra fact.

For verification, the facts are computed from the period of the instant of verification, taking
no ledger and writing nothing: holds whose expiry has passed do not count, and the limit is the
one in force (§13). Inside
the commit transaction they are computed again from the period of the commit time (§7.1), which
is NOMOS-SPEC-008 §8 step 3: if any differs, the Act is verified again with the new values, and
committed only if it is still `AUTHORIZED`.

**Facts are not established by being stated.** A stateless evaluator (one that answers a query
without committing anything) that receives a budget fact from its caller MUST NOT represent it as
established. A ledger that binds a hold or a commit to such an evaluation MUST compare every budget
fact the evaluation recorded with the value it supplies itself under the ledger lock, and MUST
refuse the binding if any differs.

---

## 7. The commit (normative)

### 7.1 One transaction

A relying party that applies budgets performs, on `AUTHORIZED`, inside the one atomic operation of
NOMOS-SPEC-008 §8:

1. Read its clock once. This instant is the commit time *t*, and it is the instant used for
   every period in steps 2 to 6.
2. Determine the applicable budgets (§5). Taking them in ascending order of budget key, for each:
   check its identity against its ledgers' (§3.4), derive the scope (§5.1), then the amount and the
   currency (§5.2), and take the period key of *t* (§4). The first refusal ends the operation with
   nothing committed.
3. Take every ledger these name, in ascending order of (budget key, scope, period key) by UTF-8
   byte order, each exclusively for the rest of the operation, creating any that do not exist.
   On each, expire stale holds (§8.4), and if the limit in force (§13) differs from the limit it
   records, record the limit in force. An amount that would take `consumed` + `held` above
   2⁵³ − 1 ends the operation (§5.2).
4. Recompute the facts of §6 from these ledgers and, if any differ from the values verified,
   verify again (NOMOS-SPEC-008 §8 step 3).
5. For each hard budget, check that the act's amount fits its ledger. If any does not, the
   operation ends with nothing committed, and the answer is `BUDGET_EXHAUSTED` (§10) naming the
   first such budget in the order of step 3.
6. Record the nonce, apply the action, add a `consume` entry to every ledger of step 3 (hard and
   advisory alike), and store the receipt (§11).

The operation is all or nothing: either every applicable ledger is charged and the act committed, or nothing is. A refusal also
leaves no ledger created, no expiry recorded and no limit recorded. Taking ledgers in one fixed order is what lets concurrent commits proceed without
deadlock.

### 7.2 The carrier selects nothing

The budget is selected by the authority and the action type; the scope and the amount by the
verified action; the period by the relying party's own clock. An Act's `issued_at`, its validity
window and every member outside `action` have no effect on any of them. A carrier therefore cannot
move an act into a cheaper period, under another scope, or out of a budget.

### 7.3 Several budgets

An act may fall under several budgets: a per-supplier year and an organisation-wide month, an
authority's budget and a relying party's stricter one. It is committed only if it fits every hard
one, and it is charged to all of them.

### 7.4 Approved overruns (informative)

A hard budget is never exceeded, with or without approval. An authority that permits approved
overruns declares two budgets over the same acts: an advisory budget at the ordinary limit, whose
`remaining` fact a rule reads (`amount > budget_remaining` escalates to the approving role), and a
hard budget at the ceiling no approval may pass.

---

## 8. Holds (normative)

A ledger that cannot be charged in the transaction that applies the change, such as one operated
by a separate service, uses holds. Holds count against the ledger from the moment they are placed.

Every refusal below changes nothing, not even the record of holds found expired: expiry follows
from the clock alone, and is recorded by the next operation that takes the ledger.

| Outcome | When |
|---|---|
| `CONFLICT` | A reserve whose `expected_state_digest` differs from the current state (§8.1) |
| `ALREADY_RESOLVED` | Settling or releasing a hold that is no longer held; carries the hold's `status` (`settled`, `released` or `expired`) |
| `AUTHORITY_REVOKED` | Settling a hold whose authorization no longer stands (§8.2) |

### 8.1 Reserve

A reserve places a hold of the act's amount on the ledger of its scope and of the period of the
instant of the reserve, with an expiry chosen by the ledger (a ledger SHOULD NOT grant holds longer
than 900 seconds). It follows §7.1 steps 1 to 5 with "place a hold" for step 6, and records the
authorization (an Act's nonce, which the ledger then never accepts again). A ledger that accepts
`expected_state_digest` refuses the reserve, without changing anything, when it differs from the
current state digest (§2.3).

### 8.2 Settle

Settling a hold moves its amount from `held` to `consumed` **in the ledger in which it was held**,
whatever period the instant of settlement is in. The hold's status is checked before its
authorization: a ledger MUST refuse to settle a hold that has expired, has been released or was authorized by an authority since revoked (NOMOS-SPEC-006) or
whose issuer's certificate path no longer resolves to the pinned root (NOMOS-SPEC-007). Settling a
settled hold again with the same settlement reference returns the original receipt and changes nothing; settling it
again with another reference, or none, is `ALREADY_RESOLVED`.

### 8.3 Release

Releasing a hold that is still held removes its amount from `held`. Release is never refused for
reasons of authority: returning capacity nobody claims cannot exceed any limit.

### 8.4 Expiry

A hold is expired at every instant at or after its expiry. Commit, reserve, settle and release, on
every ledger they take and before deciding anything on it, record an `expire` entry for each such hold and removes its amount from `held`. An expired hold cannot be
settled.

---

## 9. Reversal (normative)

A committed or settled amount whose change was later undone (a payment that failed downstream) MAY
be reversed: a `reverse` entry referencing the `consume` or `settle` entry removes its amount from
`consumed` **in the ledger that entry charged**, even if that period has ended. An entry is reversed
at most once and only in full; a second reversal of it returns the first and changes nothing.
Reversal is not an act and is not authorized by one; a relying party SHOULD record who reversed
and why.

---

## 10. Refusal: `BUDGET_EXHAUSTED` (normative)

An act that does not fit a hard budget is refused with decision `BUDGET_EXHAUSTED`. Its nonce is
not recorded, so the carrier MAY resubmit the same Act while it is unexpired, for example after
holds expire or amounts are reversed, or MAY build a new Act in the next period. Under NOMOS-SPEC-009
the status is **409** and the body carries, besides `decision`:

```json
{ "decision": "BUDGET_EXHAUSTED", "act_id": "act-7f3c…", "act_digest": "<binding digest>",
  "budget": "pub_procurement_v3#supplier_annual", "scope": "SUP-1182",
  "period": { "key": "2026", "starts_at": "2025-12-31T20:00:00.000Z", "ends_at": "2026-12-31T20:00:00.000Z" },
  "requested": 450000, "available": 120000 }
```

`period.starts_at` and `period.ends_at` are absent for `none`. A carrier MUST NOT treat
`BUDGET_EXHAUSTED` as a denial by the authority's rules: the rules authorized the act, and the
relying party's ledger has no room for it now.

---

## 11. Receipts (normative)

The receipt of a committed Act (NOMOS-SPEC-008 §9) MUST carry `budgets`: one member per ledger
charged, in the order of §7.1 step 3:

```json
"budgets": [
  { "budget": "pub_procurement_v3#supplier_annual", "scope": "SUP-1182", "period": "2026",
    "enforcement": "hard", "amount": 450000, "limit": 2000000,
    "consumed_before": 1430000, "state_digest_before": "sha256:…" }
]
```

`consumed_before` and `state_digest_before` describe the ledger as the act was checked against it,
after expiring stale holds. With the receipt and the retained Act, a third party can confirm that
the act fit (or, for advisory, by how much it did not), and replaying a ledger's entries confirms
the receipts that touched it.

---

## 12. Discovery (normative)

A relying party's document (NOMOS-SPEC-009 §3.1) MAY carry `budgets`, so a carrier can learn which
facts the relying party will supply and that a commit may answer `BUDGET_EXHAUSTED`:

```json
"budgets": [ { "budget": "rp:payments_daily", "applies_to": ["payment.create"],
               "unit": { "kind": "money", "currency": "AED", "minor_units": 2 },
               "period": { "kind": "day", "time_zone": "Asia/Dubai" } } ]
```

It MUST NOT carry a limit or any ledger state. Budgets declared by an authority need not be listed:
they are in the artifact.

---

## 13. Limits and versions (normative)

The limit of a ledger is the limit in force when the ledger is changed:

- for a budget declared by an authority, the limit in the version of the authority the act was
  verified under (which NOMOS-SPEC-008 §5.4 establishes as in force); for a hold, settlement,
  release, expiry and reversal, the limit last recorded on the ledger;
- for a relying-party budget, the limit the relying party has set.

A relying party changes the limit only of its own budgets; to apply a lower limit than an
authority declares, it declares a budget of its own (§7.3). A change of limit applies to the
ledgers of the current and later periods, never to a period that
has ended, and is itself recorded (it changes `version`). A ledger records the limit in force
whenever an act is committed or held on it (§7.1 step 3). A relying party that changes the limit of
its own budget SHOULD also record it at once on every existing ledger of the current period, so
that a reading of the ledger shows it. Lowering a limit below `consumed` +
`held` alters no entry; the hard budget simply refuses until it is back within its limit.

A new version of an authority may remove a budget. Acts verified under that version are then not
counted against it; its ledgers and entries remain.

---

## 14. Security considerations

- **A caller's running total.** Before this specification a cumulative limit could only be a rule
  over a fact the caller supplied. §6's last paragraph is the rule that closes that hole for every
  evaluator that cannot see the ledger: a stated total is never an established one.
- **Concurrency.** Two acts that each fit alone must not both commit if together they do not.
  §7.1 takes every ledger exclusively, in one order, inside the commit transaction. An
  implementation that checks capacity outside the transaction that charges it does not conform.
- **The clock.** The commit time is the relying party's. A carrier controls nothing that selects
  the period. A relying party whose clock is wrong charges the wrong period, and SHOULD keep
  synchronized time.
- **Currency confusion.** A money budget counts only acts in its own currency (§5.2). Counting
  an amount in another currency, even converted, would let an act pass a limit by choice of unit.
- **Holding capacity.** Holds deny capacity to others until they settle, are released or expire.
  A ledger bounds hold lifetimes (§8.1) and SHOULD bound the holds one authorization may place.
- **Disclosure.** Limits and balances can be commercially sensitive. Ledgers SHOULD restrict who
  can read their state. Facts disclose only what the authority's rules read, and only to the
  evaluation.
- **Overflow.** Amounts are bounded to safe integers and §5.2 refuses any change that would leave
  that range, so no implementation needs arithmetic beyond it.

---

## 15. Conformance

A conformant relying party implements §2 to §11 and §13 for every budget it applies. A conformant
sealing tool implements §3.3 for `governance.budgets`.

**Reference implementation.** `python/nomosprotocol/budgets.py`: declaration validity, budget
identity, periods, derivation of scope and amount, facts, state digests, and a ledger with the
operations of §7 to §9.

**Test vectors.** [`budget-vectors/vectors.json`](../budget-vectors/vectors.json), generated by
`budget-vectors/generate.py`, run by `budget-vectors/check.py` against the reference and by
`budget-vectors/check.mjs`, an implementation in JavaScript written from this text alone. The
cases cover periods across fixed and quarter-hour offsets, daylight saving at 02:00, at midnight
and across midnight, a time zone that repeats midnight and one that skipped a day; validity;
identity; derivation and its refusals; facts; state digests; and ledger sequences: an exact fit,
the relying party's clock at a year boundary, several budgets all or nothing, an authority's budget
with a relying party's, advisory budgets and their overflow, holds settled across a period boundary,
expiry, release, a refused settle that records nothing, a revoked authority, a stale expected
state, reversal, a lowered limit, a new
version that raises one, and a redeclared budget. Concurrency is not expressible in vectors; §14
states what an implementation must guarantee.

---

## Changelog

- **0.1.0** (2026-11-29): first Draft.
