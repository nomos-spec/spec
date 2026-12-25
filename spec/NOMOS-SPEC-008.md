# NOMOS-SPEC-008: Act Binding

**Status:** Active (as of 0.7.0). The revisions in `spec/drafts/` (0.8.0, 0.9.0, 0.10.0) remain Drafts until an independent implementation passes their vectors
**Version:** 0.7.0
**Extends:** NOMOS-SPEC-001 v2.2.0 with amendment 2.3.0, NOMOS-SPEC-007 rev. 1.9.0, NOMOS-SPEC-010 0.1.0
**Proposed:** 2026-09-27
**Active since:** 2026-12-23: a second, independent verifier passed every published 0.7.0 vector and all 1,804 derived mutants (§10)
**Authors:** Safehaven AI Corp. / NOMOS Protocol Working Group

---

## Abstract

NOMOS-SPEC-001 makes an institution's rules a sealed, portable object. NOMOS-SPEC-007 lets a
system that has never met the institution establish that those rules are genuine. Neither says
anything binding about the *action*: a verdict is computed over caller-supplied facts, and nothing
ties it to the change that is later made.

That leaves five gaps an autonomous agent can exploit without breaking any cryptography:

1. **It can skip the check.** A verdict is advice unless the system that makes the change
   refuses changes that lack one.
2. **It can lie to the check.** If the agent supplies the facts, the rules evaluate the agent's
   story, not the world.
3. **It can change the action after the check.** A verdict for $4,000 is not a verdict for
   $400,000 unless it is bound to the amount.
4. **It can withhold a fact.** If a missing fact counts as false, an agent that cannot forge the
   statement that would deny it can simply leave that statement out.
5. **It can present yesterday's rules.** A genuine, unrevoked version of an authority that has
   since been replaced still verifies, unless currency is a condition of its own.

This document defines the **Act**: a self-verifying package that carries an exact change together
with everything needed to prove the change is legitimate — the sealed rules, the certificates,
facts as signed testimony from authorized witnesses, and human consents signed over this Act
alone. The **relying party** — the ledger, registry or API that would commit the change — verifies
the Act itself, locally and deterministically, and commits exactly the change it verified or
nothing.

A fact the Act does not establish is treated as unknown, never as false, and nothing is
committed while an unknown fact could still change the outcome (§6.2).

The consequence is a different security property from a gateway's. An agent is free to bypass
every NOMOS component. Its act still cannot take effect, because the only system able to make the
change is the one that demands the proof.

**Status of this document.** Active since 2026-12-23. It is published with a reference implementation
and forty-six test vectors (§10). Two implementations by the authors and a second, independent one
pass every vector; §10 states plainly what that covers and what it does not.

---

## Table of Contents

1. Terminology
2. The Act
3. Testimony
4. Consent and the binding digest
5. Validity, audience and replay
6. Verification at the relying party
7. Facts and their sources
8. The commit rule
9. Receipts
10. Conformance and implementation status
11. Security considerations
12. Example

---

## 1. Terminology

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHOULD**, **RECOMMENDED**, **MAY**
and **OPTIONAL** are to be interpreted as described in RFC 2119.

**Act** — a signed-statement bundle proposing one exact change to one relying party (§2).

**Presenter** — whoever assembles and submits an Act, typically an AI agent. The presenter's own
assertions carry no authority except over facts the rules explicitly let it supply (§7).

**Relying party** — the system that would commit the change: the system of record for the state
being changed. It pins its own root (NOMOS-SPEC-007 §4.1), holds its own identifier, its own state
and its own nonce ledger.

**Witness** — the holder of a key certified with `claim` scope (NOMOS-SPEC-007 rev. 1.8 §3.4.1).

**Approver** — the holder of a key certified with `consent` scope.

**Commit** — the relying party's application of the Act's `action` to its state.

---

## 2. The Act

```jsonc
{
  "act_version":   "1",
  "act_id":        "act-7f3c…",
  "nonce":         "<base64, at least 128 bits of entropy>",
  "issued_at":     "2026-10-01T11:59:00.000Z",
  "expires_at":    "2026-10-01T12:04:00.000Z",
  "relying_party": "acme-bank:core-ledger",
  "action": {
    "type":    "approve_loan",
    "subject": "APP-1042",
    "params":  { "amount": 75000, "loan_purpose": "home_improvement", "has_cosigner": false }
  },
  "authority": {
    "artifact":  { /* sealed .nomos (NOMOS-SPEC-001), status "sealed" */ },
    "key_certs": [ /* NOMOS-SPEC-007 certificates for the sealing key, every witness and every approver */ ]
  },
  "testimony":       [ /* §3 */ ],
  "consents":        [ /* §4 */ ],
  "presenter_facts": { /* OPTIONAL, §7 */ }
}
```

| Field | Required | Meaning |
|---|---|---|
| `act_version` | REQUIRED | `"1"`. Any other value MUST be rejected as `MALFORMED`. |
| `act_id` | REQUIRED | Presenter-chosen identifier, for logs and receipts. |
| `nonce` | REQUIRED | Single-use value (§5.2). |
| `issued_at`, `expires_at` | REQUIRED | Validity window (§5.1). |
| `relying_party` | REQUIRED | The one system allowed to commit this Act (§5.3). |
| `action.type` | REQUIRED | The kind of change, e.g. a tool or operation name. |
| `action.subject` | OPTIONAL | Who or what the change is about. Testimony that names an `about` MUST match it (§3.3). |
| `action.params` | REQUIRED (may be empty) | The exact parameters of the change. These are both what gets committed and facts in their own right (§7). |
| `authority.artifact` | REQUIRED | The sealed rules. |
| `authority.key_certs` | REQUIRED | One unordered set of certificates covering every key whose statement is in the Act. |
| `testimony` | OPTIONAL | Signed facts. |
| `consents` | OPTIONAL | Signed approvals of this Act. |
| `presenter_facts` | OPTIONAL | Facts the presenter asserts itself; accepted only where §7 allows. |

An Act has no presenter signature. Who assembled it is irrelevant to whether it is legitimate; a
relying party MAY log presenter identity from its transport, but MUST NOT let it affect the
verdict.

---

## 3. Testimony

### 3.1 The statement

```jsonc
{
  "claim":       "dti_ratio",
  "value":       0.31,
  "about":       "APP-1042",
  "as_of":       "2026-10-01T11:30:00.000Z",
  "valid_until": "2026-10-02T11:30:00.000Z",
  "kid":         "<witness key id>",
  "algorithm":   "Ed25519",
  "signature":   "<base64>"
}
```

`algorithm` is `Ed25519` or `ES256` (NOMOS-SPEC-010), and `signature` is that suite's encoding.
Any other `algorithm`, or a missing one, makes the Act `MALFORMED` (`bad_testimony`). A witness
whose key is held in a KMS or HSM signs `ES256`. An ES256 signature MUST be low-S (NOMOS-SPEC-010
§4): testimony signatures are inside the binding digest (§4.3), so a second encoding of the same
statement would change the digest without changing a fact.

### 3.2 Signed payload (normative)

`JCS({ claim, value, about, as_of, valid_until, kid })`, with `about` as `null` when absent.
`algorithm` and `signature` are not signed. The key's type fixes the suite, so `algorithm` can
only make a statement fail, never pass.

### 3.3 Validity (normative)

A relying party MUST reject the Act if any testimony statement:

1. has a `kid` that does not resolve (NOMOS-SPEC-007 rev. 1.9 §4.6) — `TESTIMONY_INVALID`;
2. is signed by a key whose effective scope does not permit this `claim` under this statement's
   suite (rev. 1.9 §3.8) — `TESTIMONY_OUT_OF_SCOPE`. A key enrolled as a passkey
   (`suite:WebAuthn-ES256`) never testifies;
3. has an invalid signature — `TESTIMONY_INVALID`, with the NOMOS-SPEC-010 reason
   (`bad_signature`, `bad_encoding`, `high_s`, `suite_key_mismatch`);
4. is outside `[as_of, valid_until]` at verification time — `TESTIMONY_INVALID`, reason `stale`;
5. names an `about` different from `action.subject` — `TESTIMONY_INVALID`, reason
   `wrong_subject`.

Invalid testimony rejects the whole Act. It is never silently dropped: a presenter that includes
a forged or stale statement has shown something about itself that the relying party should record.

Testimony is not bound to one Act. A witness attests a fact about the world; the same statement
MAY support several Acts within its validity window. What binds testimony to a particular Act is
the binding digest (§4.3), which covers every testimony statement the Act carries.

---

## 4. Consent and the binding digest

### 4.1 The statement

```jsonc
{
  "binding_digest": "<hex SHA-256, §4.3>",
  "role":           "SENIOR_APPROVER",
  "decision":       "approve",
  "signed_at":      "2026-10-01T11:59:30.000Z",
  "kid":            "<approver key id>",
  "algorithm":      "Ed25519",
  "signature":      "<base64>"
}
```

`algorithm` is `Ed25519`, `ES256` or `WebAuthn-ES256` (§4.5). Any other value, a missing one, or a
WebAuthn consent without `authenticator_data`, `client_data_json` and `signature` as strings,
makes the Act `MALFORMED` (`bad_consent`).

### 4.2 Signed payload (normative)

`JCS({ binding_digest, role, decision, signed_at, kid })`, for every suite. A WebAuthn consent
signs it indirectly, through the challenge (§4.5).

### 4.3 The binding digest (normative)

```
binding_core = {
  act_version, act_id, nonce, issued_at, expires_at, relying_party,
  action,
  artifact_hash:    authority.artifact.seal.hash,
  testimony_digest: SHA-256( JCS( testimony, sorted by the JCS encoding of each statement ) )
}
binding_digest = hex( SHA-256( JCS(binding_core) ) )
```

The binding digest fixes the exact change, the exact rules, the exact facts, the audience and the
single-use nonce. An approver's signature over it approves that combination and nothing else.
Changing any parameter, swapping the rules, substituting a fact or re-addressing the Act produces
a different digest and invalidates every consent (reason `binding_mismatch`).

### 4.4 Counting consents (normative)

When the rules return `ESCALATED` with escalation `E` (§6 step 9), let `role` be
`E.role_required` and `n` be `E.required_consents` (NOMOS-SPEC-001 v2.2.0 §3.7; default 1).

**Who a consent counts for.** The approver key MUST resolve (NOMOS-SPEC-007 rev. 1.9 §4.6) with
an effective scope that admits `consent` for the statement's `role`, under the statement's suite,
and that carries an `approver` term (rev. 1.9 §3.7). A path without one is refused on dimension
`approver`, so a key certified to consent but not tied to a person is `CONSENT_OUT_OF_SCOPE`.
The consent counts for the person that term names.

**Path independence.** The relying party MUST evaluate every candidate path to the approver key
that validates and is admitted (rev. 1.9 §4.2a). If they do not all carry the same `approver`,
the consent is `CONSENT_INVALID` (`approver_ambiguous`). Otherwise the presenter could choose who
a consent counts for by choosing which certificates to send, and the presenter would become an
input to the verdict. A pool holds at most 20 certificates (rev. 1.9 §4.5), which bounds the
number of candidate paths. Each certificate signature needs verifying only once per resolution.

**The count.** The escalation is satisfied when consent statements from **`n` distinct
approvers** each:
- resolve as above;
- carry a valid signature and a `binding_digest` equal to this Act's;
- have `decision: "approve"` and `role` equal to `E.role_required`.

Two consents from different keys of one person count once. The same approval presented twice
counts once. An approver who signs from a laptop key and a phone passkey is still one approver.

A consent that fails signature, scope or binding checks rejects the Act (`CONSENT_INVALID`,
`CONSENT_OUT_OF_SCOPE`) rather than being ignored. A valid consent for a different role is
ignored.

### 4.5 Consent by passkey (normative)

A consent with `algorithm: "WebAuthn-ES256"` is a WebAuthn assertion:

```jsonc
{
  "binding_digest":     "<hex, §4.3>",
  "role":               "SENIOR_APPROVER",
  "decision":           "approve",
  "signed_at":          "2026-10-01T11:59:30.000Z",
  "kid":                "<the passkey's key id>",
  "algorithm":          "WebAuthn-ES256",
  "authenticator_data": "<base64url>",
  "client_data_json":   "<base64url>",
  "signature":          "<base64url, DER>"
}
```

Let `P` be the §4.2 payload. The relying party MUST accept the statement only if all of these hold:
1. **Scope.** The key resolves as in §4.4, and its effective scope contains
   `suite:WebAuthn-ES256` (rev. 1.9 §3.6).
2. **Client data.** `client_data_json` decodes to UTF-8 JSON whose `type` is `"webauthn.get"`
   and whose `challenge` is `base64url(SHA-256(P))`, unpadded.
3. **Authenticator data.** `authenticator_data` is at least 37 bytes, with the user-present and
   user-verified flags both set.
4. **Signature.** `signature` verifies under the resolved key over `authenticator_data ‖
   SHA-256(client_data_json)`.

These are the checks of NOMOS-SPEC-010 §5. A failure is `CONSENT_INVALID`, with that
specification's reason: `bad_client_data`, `challenge_mismatch`, `user_not_verified`,
`bad_encoding` or `bad_signature`.

The challenge commits to `P`, so the approval binds the exact Act (through `binding_digest`), the
role, the decision and the time. The authenticator's signature counter is not checked: approvals
are single-use through the Act's nonce (§5.2), not through the counter. The passkey's origin
binding is enforced by the authenticator and the browser, and once the key itself is certified
the protocol does not depend on it. A relying party SHOULD record `client_data_json.origin` in
its receipt (§9).

---

## 5. Validity, audience and replay

### 5.1 Window

`expires_at` MUST be later than `issued_at`, and the window SHOULD NOT exceed 300 seconds. A
relying party MUST reject an Act before `issued_at` (`NOT_YET_VALID`) or after `expires_at`
(`EXPIRED`), and MAY reject windows longer than its own configured maximum (`MALFORMED`).

### 5.2 Nonce

A relying party MUST keep a ledger of the nonces of committed Acts for at least as long as those
Acts could still be valid, and MUST reject an Act whose nonce is in the ledger (`REPLAYED`).
Recording the nonce and committing the action MUST be one atomic operation (§8).

### 5.3 Audience

A relying party MUST reject an Act whose `relying_party` is not its own identifier
(`WRONG_RELYING_PARTY`). An Act approved for one ledger cannot be replayed against another.

### 5.4 The authority in force (normative)

A genuine authority is not necessarily a current one. An issuer that replaces version 1.2 of its
rules with version 1.3 has not said version 1.2 was wrong, and a seal on version 1.2 remains
genuine. Two different questions follow, and a relying party MUST keep them apart:

| Question | Answered by |
|---|---|
| Was this version valid for a decision made at time t? (historical verification) | The seal, the issuer's chain, and revocation statements dated before t (§9) |
| May this version authorize a new action at time t? (new authorization) | The version the issuer designates as in force at t, established by this section |

A **superseded** version remains valid for historical verification and cannot authorize a new
action. A **revoked** version (NOMOS-SPEC-006) is withdrawn for both.

After step 5 resolves the issuer, a relying party MUST establish that the Act's artifact is the
version in force at verification time, from exactly one of two sources:

1. **Its own record.** A relying party that keeps a record of the version in force for an
   `artifact_id` (a seal hash, maintained from statements published by the issuer) MUST use it,
   and MUST NOT consult an in-force statement for that `artifact_id`. If the Act's
   `seal.hash` differs from the recorded one, the result is `SUPERSEDED`, naming the in-force
   seal hash.
2. **An in-force statement.** Otherwise, the Act MAY carry `authority.in_force`:

```jsonc
{
  "artifact_id": "vector-lending-acts",
  "version":     "1.3.0",
  "seal_hash":   "<the artifact's seal.hash>",
  "as_of":       "2026-10-01T06:00:00.000Z",
  "valid_until": "2026-10-02T06:00:00.000Z",
  "kid":         "<the artifact's seal.kid>",
  "algorithm":   "Ed25519",
  "signature":   "<base64>"
}
```

   `algorithm` is `Ed25519` or `ES256`, and MUST be a suite the sealing key's effective scope
   permits.

   The signed payload is `JCS({ artifact_id, version, seal_hash, as_of, valid_until, kid })`. It
   is valid only if its `artifact_id`, `version` and `seal_hash` equal the artifact's own, its
   `kid` is the artifact's sealing `kid` and the signature verifies under the key step 5
   resolved, `valid_until` is later than `as_of` by at most 86,400 seconds, and verification time
   falls inside `[as_of, valid_until]`. An issuer that supersedes a version stops issuing
   statements for it; the old version stops authorizing within a day at most, without any call
   to the issuer.

If neither source establishes the version, the result is `VERSION_UNVERIFIED`, with
`reason_code` `no_in_force_evidence`, `bad_statement`, `statement_mismatch`, `bad_signature`,
`statement_window` or `stale`. A relying party MUST also reject an artifact whose seal hash its
revocation source lists (NOMOS-SPEC-006) as `ARTIFACT_REVOKED`, whatever the in-force source says.

The in-force statement is not part of the binding digest (§4.3): it establishes the currency of
the rules, which the digest already fixes by `artifact_hash`. An authorized result reports
`in_force_source`: `record` or `statement`.

A reservation or hold already authorized under the version in force at its own verification time
is not undone by a later supersession; a relying party that rechecks before final settlement
MUST recheck revocation and MUST NOT reject for supersession alone.

### 5.5 Currency policy (normative)

For each authority it accepts, a relying party MUST declare exactly one currency policy, the
rule by which §5.4 establishes the version in force:

| Policy | Version in force established from | An authority with no record |
|---|---|---|
| `record` | The relying party's own record only. An in-force statement is never read. | `VERSION_UNVERIFIED`, reason `not_in_record` |
| `record_or_statement` | Its record where it keeps one; otherwise an in-force statement (§5.4, source 2) | As §5.4 |

**`record` is RECOMMENDED wherever compromise of the state would be material.** It is the only
policy under which compromise of an issuer's sealing key cannot authorize anything new. Under
`record_or_statement`, a stolen sealing key can seal a new version of the rules and sign a
statement declaring that version in force, and both verify (R-19, Theorem 9.4). Under `record`,
the forged version is not the one recorded, so it is `SUPERSEDED` or `VERSION_UNVERIFIED`. The
relying party maintains its record from the issuer's publications through its own process, as it
maintains its pinned root.

There is no default. A verifier configured without a policy is misconfigured. It does not fall
back to either policy. An authorized result reports `currency_policy` alongside
`in_force_source`.

---

## 6. Verification at the relying party (normative)

A relying party MUST perform these steps in order and stop at the first failure:

| Step | Check | Failure |
|---|---|---|
| 1 | Envelope well-formed and canonicalizable under RFC 8785 (no non-finite numbers); `act_version` known; artifact sealed; certificate set ≤ 20 | `MALFORMED` |
| 2 | `relying_party` is this system | `WRONG_RELYING_PARTY` |
| 3 | Now is inside the window | `NOT_YET_VALID`, `EXPIRED` |
| 4 | Nonce not already used | `REPLAYED` |
| 5 | The artifact's sealing key resolves for the artifact (NOMOS-SPEC-007 rev. 1.9 §4.2a, scope admission included, so a statement key cannot seal), then the seal verifies under it (rev. 1.9 §4.7) | Any NOMOS-SPEC-007 rev. 1.9 §4.4 outcome, e.g. `ISSUER_NOT_RECOGNIZED`, `OUT_OF_SCOPE`, `SEAL_INVALID` |
| 5a | The artifact is not revoked and is the version in force (§5.4), under the declared currency policy (§5.5) | `ARTIFACT_REVOKED`, `SUPERSEDED`, `VERSION_UNVERIFIED` |
| 5b | The artifact contains no two `escalate` decisions of equal `priority` naming different escalations (NOMOS-SPEC-001 amendment 2.3.0) | `MALFORMED`, `ambiguous_escalation` |
| 6 | Every testimony statement is valid (§3.3) | `TESTIMONY_INVALID`, `TESTIMONY_OUT_OF_SCOPE` |
| 7 | Every fact arrived through its declared channel and has its declared type (§7, §7.1) | `FACT_SOURCE_VIOLATION`, `FACT_TYPE_VIOLATION` |
| 8 | Evaluate the sealed rules over exactly those facts (NOMOS-SPEC-001 §4, including §4.6), three-valued (§6.2) | `INCOMPLETE` |
| 9 | If the result is `ESCALATED`, count consents (§4.4) | `CONSENT_INVALID`, `CONSENT_OUT_OF_SCOPE` |

The verdict:

| Verdict | Meaning | Commit? |
|---|---|---|
| `AUTHORIZED` | The rules permit the action, or an escalation was satisfied by consent (`by_consent: true`) | Yes, exactly `action` |
| `DENIED` | The rules forbid the action, or no rule matched under `default_outcome: block` | No |
| `ESCALATED` | Consent is required and not yet sufficient; the response reports `consents_valid` and `consents_required` | No |
| `INCOMPLETE` | A rule that could block or escalate, and outranks the result, cannot be decided on the facts presented (§6.2); the response reports `open_rules` and `open_facts` | No |
| any failure above | The Act could not be established | No |

The presenter can resubmit an escalated action with consents added, as a new Act with a new
nonce. Approvers sign that new Act's binding digest.

### 6.0 Rulings and obligations (normative)

A decision whose first outcome (`then[0].type`) is `emit`, or is `action` naming an action the
artifact declares in `execution.actions` (NOMOS-SPEC-001 §3.8, §4.3), is an **obligation**: it records
an event or requests a declared action. It never permits, refuses or escalates the action an Act
proposes. A relying party MUST leave obligations out of evaluation and
resolution (§6.1, §6.2): an obligation is never the deciding decision, never outranks one, and never
holds a result open. A relying party MAY report the obligations whose condition is TRUE.

A decision whose first outcome is `set`, `action` naming an action `execution.actions` does not
declare, or a type NOMOS-SPEC-001 does not define, makes the artifact unevaluable: the relying party
MUST return `MALFORMED` (`unevaluable_rules`). A relying party that does not evaluate variables
cannot know what the rules decide, and an undeclared action may be a ruling written in the wrong
form (`action_name: "route_to"`), which a relying party must not read as permission.

Before 0.7.0, an `emit` or `action` decision made the artifact unevaluable. That refused every Act
under an authority that also logs or reports, although NOMOS-SPEC-001 has always allowed both.

---

### 6.1 No rule matched (normative)

When no decision matches, the outcome is the artifact's `logic.resolution.default_outcome`
(NOMOS-SPEC-001 v2.2.0 §4.6). **If the field is absent, a SPEC-008 relying party MUST treat it as
`block`.** An Act that proves nothing commits nothing.

---

### 6.2 Undecided rules (normative)

A relying party MUST evaluate every decision's `when` condition to one of three values: **TRUE**,
**FALSE** or **UNDECIDED**.

1. A fact is *absent* when no channel (§7) supplied it, or it was supplied as `null`.
2. A comparison, `in`, `contains`, `between`, `matches`, or bare field reference that reads an
   absent fact is UNDECIDED. `exists(f)` is TRUE if `f` is present. If `f` is absent, `exists(f)`
   is FALSE when `f`'s input declares source `action` or `relying_party`, and UNDECIDED for any
   other source. Absence decides only where it is authoritative: the action is exactly what will
   be committed, and the relying party reads its own state, but a missing witness statement says
   nothing about the world.
3. A primitive whose operands are present but outside its domain is UNDECIDED. Ordering
   comparisons (`>`, `>=`, `<`, `<=`) need two numbers or two strings; `==` and `!=` need two
   values of the same JSON type; `between` needs a number; `matches` needs a string; `in` and
   `contains` need a string, number or boolean on the left; a bare field reference needs a
   boolean. Booleans are not numbers. A value of the wrong kind says nothing decisive about the
   condition, and reading it as FALSE would let a presenter silence a deny rule by choosing the
   kind, for example a string inside an object-typed parameter, which §7.1 does not inspect.
   This replaces NOMOS-SPEC-001 §4's reading of such a comparison as false, for SPEC-008 relying
   parties.
4. `and`, `or` and `not` follow Kleene's strong three-valued logic: `and` is FALSE if either side
   is FALSE, otherwise UNDECIDED if either side is UNDECIDED, otherwise TRUE; `or` is TRUE if
   either side is TRUE, otherwise UNDECIDED if either side is UNDECIDED, otherwise FALSE;
   `not UNDECIDED` is UNDECIDED.

Resolution (NOMOS-SPEC-001 §4) runs over the decisions whose condition is TRUE, unchanged, with
one tie made explicit: when two TRUE decisions share the highest priority and the tie order ranks
their outcomes equally, the one listed first in `logic.decisions` decides. Let
`D` be the deciding decision, or none when the outcome came from `default_outcome`. A decision
`X` **outranks** `D` when `D` is none, when `X.priority > D.priority`, or when the priorities
are equal and the artifact's `tie_breaker` ranks `X`'s outcome above `D`'s.

If the outcome is `allow` or `escalate`, and any decision whose outcome is `block` or `escalate`
is UNDECIDED and either

- (i) outranks `D`, or
- (ii) has `D`'s priority, has outcome `escalate` while `D`'s outcome is `escalate`, and names a
  different `escalation_id` than `D`,

the relying party MUST return `INCOMPLETE` and MUST NOT commit. Clause (ii) exists because
neither of two equal-priority escalations outranks the other: without it, a presenter could
withhold the fact that triggers the stricter escalation and have the weaker one's approvers
authorize the act. Consents are not counted: no approval stands in for a fact the Act does not establish.
The response carries `open_rules` (those decisions' ids, highest priority first) and
`open_facts` (the fields that left those decisions undecided, absent or outside a primitive's
domain, sorted). A `block` outcome is returned as
`DENIED` regardless, since a denial commits nothing.

The remedy is a new Act carrying testimony for the open facts. A witness that knows a fact is
absent in the world says so: a credit bureau testifies `bankruptcy_active: false`, not nothing.

## 7. Facts and their sources (normative)

Every fact the rules read arrives through exactly one of four channels:

| Channel | Where it comes from | Who controls it |
|---|---|---|
| `action` | `action.params`, plus `action_type` = `action.type` | The presenter proposes it, and it is exactly what gets committed |
| `testimony` | Valid testimony statements (§3) | Certified witnesses |
| `relying_party` | The relying party's own state at verification time | The system of record |
| `presenter` | `presenter_facts` | The presenter alone |

The artifact declares the permitted channel of each input in
`data_contract.inputs.<name>.source` (NOMOS-SPEC-001 v2.2.0 §3.5). A relying party MUST reject the
Act with `FACT_SOURCE_VIOLATION` if:

- a fact arrives through a channel other than the one its input declares;
- a fact name arrives through more than one channel;
- a fact is supplied for an input that declares no `source`.

### 7.1 Types (normative)

Every input that declares a `source` MUST also declare a `type` (NOMOS-SPEC-001 §3.5). A
relying party MUST reject the Act with `FACT_TYPE_VIOLATION`, naming the field, if a present
fact's value does not have its input's declared type. A `null` value is absence (§6.2), not a type
error.

| Declared type | Accepted JSON value |
|---|---|
| `string` | string |
| `number` | finite number (never a boolean, NaN or an infinity) |
| `integer` | finite number with an integral value (never a boolean) |
| `boolean` | `true` or `false` |
| `date` | string in RFC 3339 `full-date` form |
| `datetime` | string in RFC 3339 `date-time` form |
| `enum` | string that is a member of the input's `enum` array |
| `object` | object |
| `array` | array |

An input with no `type`, or with a type the relying party does not recognize, fails closed:
every value supplied for it is a type violation.

The check applies to every channel. Its purpose is the action channel: the presenter chooses the
action's parameters, and a parameter of the wrong type makes every comparison that reads it FALSE.
Without this check, an agent could send `"amount": "300000"` so that `amount > 50000` never holds
while a relying party that coerces the string commits $300,000. A type error is refused before any
rule is read. §7.1 inspects an input's own value; a field inside an object- or array-typed
input is covered by §6.2 rule 3, which makes a comparison on a value of the wrong kind
undecided rather than false.

This is what closes the lying-presenter gap. A presenter can still *propose* any change it likes,
and the proposed amount is a trustworthy fact precisely because it is what will be committed. What
a presenter can no longer do is supply the facts that decide whether that change is legitimate,
unless the institution's own rules say it may.

The channel rules decide who may *supply* a fact; §6.2 decides what happens when nobody does.
Together they close both halves of the gap: a presenter can neither invent a fact the rules read
nor gain anything by leaving one out.

Relying-party facts take a particular role. At the point where a change lands, the system of
record already knows much of what the rules need: the balance, the leave already taken, whether
this is a first loan. Declaring those inputs `relying_party` means no one supplies them at all;
they are read from the state being changed.

---

## 8. The commit rule (normative)

On `AUTHORIZED`, the relying party MUST:

1. apply exactly `action` — the same `type`, `subject` and `params` the verification evaluated —
   and nothing else;
2. record the nonce in the same atomic operation as the change;
3. re-read any `relying_party` facts inside that same operation, and abort if they differ from
   the values evaluated.

Step 3 closes the time-of-check to time-of-use gap for the system's own state: if the balance
moved between verification and commit, the Act is re-verified or refused.

On any other verdict, the relying party MUST NOT apply any part of `action`.

---

## 9. Receipts

A relying party SHOULD append a receipt for every verification to its audit trail:

```jsonc
{ "act_id": "act-7f3c…", "act_digest": "<binding digest>", "decision": "AUTHORIZED",
  "rule": "R6", "by_consent": true,
  "verified_at": "2026-10-01T11:59:40.000Z", "committed_at": "2026-10-01T11:59:41.000Z",
  "relying_party_facts": { "is_first_loan": false }, "in_force_source": "record",
  "currency_policy": "record", "consent_origins": ["https://approve.acme-bank.example"] }
```

A receipt MUST record `verified_at`, `relying_party_facts` — the exact relying-party values §6
evaluated — `in_force_source` (§5.4) and `currency_policy` (§5.5), because those are the inputs to
the verdict the Act does not carry. It SHOULD record the `origin` of each passkey consent (§4.5). With them,
the receipt plus a retained copy of the Act lets any third party re-run §6 later and reach the
same verdict, given the relying party's pinned root and the revocation statements dated before
`verified_at` (NOMOS-SPEC-006, NOMOS-SPEC-007 §5). An auditor needs no access to the agent, the
presenter or any NOMOS service.

---

## 10. Conformance and implementation status

A conformant relying party implements §5–§8 in full. A conformant presenter produces Acts that
follow §2–§4.

**Reference implementation.** `act-vectors/act_verify.py` (the `nomosprotocol.act` module of the published `nomosprotocol` package): the Python verifier (§6 in full and a
Nomos-Expr v1 evaluator), on the shared `python/nomosprotocol` package for NOMOS-SPEC-007 rev. 1.9
resolution and NOMOS-SPEC-010 suites.

**Test vectors.** `act-vectors/vectors.json`, generated deterministically by
`act-vectors/generate.py` from published seeds and `act-vectors/pub_lending_v1.nomos`;
`act-vectors/check.py` runs them. The cases include: authorization by rule; denial by rule; a presenter asserting a testimony fact; the rule
issuer attempting to testify; a witness outside its claim set; escalation with zero, one and a
duplicated consent; dual consent; an action altered after consent; an approver claiming a role it
lacks; no rule matching under default deny; expiry; wrong audience; replay; stale testimony;
testimony about another subject; rules from an uncertified issuer; a tree-shaped certificate
set presented in reverse; a withheld fact that would have denied the action; and a withheld fact
that would have denied an action two approvers then consented to; an action parameter of the wrong
type; a withheld witness statement read by `exists()`; and a wrong-typed field inside an
object-typed parameter; a superseded version presented after supersession; a revoked
authority; an in-force statement accepted, presented stale, and absent; an authority with
equal-priority escalations naming different escalations (refused since 0.6.0); two keys of one
approver counted once; two approvers counted twice; a consent key not tied to a person; a key
certified as two people; a passkey consent that authorizes, one whose user was not verified, one
whose challenge was made for another role, and one from a registration ceremony; an ES256
witness; a passkey presented as a witness; and record-only currency with and without a record.
Forty-six cases in all; `act-vectors/README.md` lists every one. `check.py` also builds two cases JSON cannot carry, a NaN and an infinite
amount.

**Known gaps (disclosed).**

- **Independent implementation (met 2026-12-23).** Until this date both implementations, the Python
  reference and the hosted platform's TypeScript verifier, were by the authors, and a second-party
  implementation was the condition for promotion. [`1OF1Research/nomos-verifier`](https://github.com/1OF1Research/nomos-verifier) is a clean-room Rust
  verifier by 1OF1 Research, built from this document, NOMOS-SPEC-007, NOMOS-SPEC-010,
  `IMPLEMENTING.md` and the published vectors. Its own CI fetches the vector files at commit
  `9be5dd1`, checks their SHA-256 and passes all 46 Act vectors and all 1,804 derived mutants field
  for field ([run 51115550188](https://github.com/1OF1Research/nomos-verifier/actions/runs/51115550188)). Its independence from the reference implementations is the implementer's own statement, documented in a dated build record (`record/` in its repository); its code was published in one sitting, so that record, not the git history, is the evidence. The authors checked that the vector files its CI fetches are byte-identical to this repository's, read its test harness, and confirmed that every verdict comes from its own verifier and is compared against the published `expected`. It does not cover the Draft revisions 0.8.0, 0.9.0 and 0.10.0.
- **Draft amendments underneath.** This document extends NOMOS-SPEC-001 amendments 2.2.0 and 2.3.0,
  which are still in `spec/drafts/`. The rules an Act depends on from them (declared fact sources,
  the unmatched outcome, consent counts, refused equal-priority escalations) are exercised by the
  vectors the independent verifier passed; folding the amendments into NOMOS-SPEC-001 is a separate step.
- Revocation freshness for witness and approver keys follows NOMOS-SPEC-007 §5 unchanged; freshness
  staples for statement keys are not yet specified.
- Effects that are not state changes — sending a message, publishing a statement — need a relying
  party at the outbound gateway. This document does not specify one.
- Relying parties that cannot run §6 themselves need an adapter in front of them. The adapter then
  holds the only credential that can change that system, and inherits the relying party's duties.

---

## 11. Security considerations

**11.1 The relying party is the enforcement point.** Every property here depends on the system of
record refusing changes that do not arrive as a verified Act. A relying party that also accepts
unverified changes through another interface has not adopted this specification for that
interface.

**11.2 The presenter is untrusted by design.** Nothing in §6 depends on the presenter's honesty,
competence or identity. A hallucinating, compromised or adversarial agent can at worst submit Acts
that fail.

**11.3 Separation of issuing rules, stating facts and approving acts.** A sealing key cannot testify
or consent (NOMOS-SPEC-007 rev. 1.8 §3.4.1, §3.5). Compromise of the rule issuer alone cannot
fabricate the facts the rules read, and compromise of a witness alone cannot change the rules.

**11.4 Witness honesty is a governance question.** Certification bounds *which* facts a key may
assert, not whether its assertions are true. Institutions choose their witnesses; this document
makes that choice explicit, signed and revocable.

**11.5 Presenter facts are an explicit, visible risk.** A `presenter` source is the institution
saying "we accept the agent's word for this". Rules SHOULD use it only for low-stakes inputs, and
reviewers can find every such input by reading the artifact's data contract.

**11.6 Silence is not evidence.** An Act can only carry statements its presenter chose to
include, so a verifier that read a missing fact as false would let the presenter decide which
rules apply by deciding what to omit. §6.2 removes that choice: a rule that could stop the
action and that the Act cannot decide prevents the commit. The cost falls on witnesses, who must
state negative facts explicitly, and on rule authors, whose permissive rules commit nothing until
every rule above them is decided — the intended trade. The same reasoning governs `exists()`
(§6.2 rule 2): it is decided by absence only for the action and the relying party's own state,
the two channels where absence is a fact rather than an omission.

**11.7 A value of the wrong type is a way to be silent.** A comparison that cannot be evaluated
was FALSE in 0.2.0, and a FALSE deny rule is as good to an attacker as an absent one. 0.3.0
closes this in two layers: §7.1 refuses an input whose own value has the wrong type before any
rule is read, and §6.2 rule 3 makes any primitive whose operands are outside its domain
UNDECIDED, which covers fields nested inside an input and keeps the omission guarantee
independent of the type check.

**11.8 Revocation is not supersession.** A verifier that asks only "is this authority genuine and
unrevoked?" accepts an obsolete rule set for a new action: the issuer replaced it without ever
saying it was wrong. §5.4 makes currency a separate condition. The two failures call for different
remedies: a superseded Act is re-presented under the version in force; a revoked authority has
nothing to re-present.

---

## 12. Example

The vectors walk one policy — consumer lending — through every case. Three illustrate the whole
design:

- `denied_by_rule` — a $250,000 loan; the credit bureau testifies a DTI of 58%; rule R3 denies it.
- `agent_asserts_a_testimony_fact` — the same loan, but the agent omits the bureau's DTI and
  supplies 38% itself. `FACT_SOURCE_VIOLATION`: the rules declare DTI a testimony fact, so the
  agent's number is never evaluated.
- `action_altered_after_consent` — a $75,000 loan approved by two senior approvers; the agent then
  changes the amount to $750,000 and resubmits with the same consents. `CONSENT_INVALID`,
  `binding_mismatch`: the approvals were for a different change.
- `omitted_fact_withholds_authorization` — a $4,000 loan R0 would permit, presented without the
  bureau's bankruptcy statement. `INCOMPLETE`, `open_rules: ["R1"]`: the rule that denies
  bankrupt applicants outranks R0 and cannot be decided, so nothing is committed.

---

## Changelog

- **Active (2026-12-23).** Status Draft → Active, with the text of 0.7.0 unchanged. The exit condition in §10
  was met by [`1OF1Research/nomos-verifier`](https://github.com/1OF1Research/nomos-verifier) (Rust, MIT, 1OF1 Research). Building it, they found that
  the mutant recipe in `act-vectors/README.md` was given only in outline, with two operators exact
  only in `mutants.py`; the README now states every operator exactly.

- **0.6.0** — Act enforcement as infrastructure (RFC-0001 changes 4–7).
  - **Consents count by person (§4.4).** Consent keys carry an `approver` term (NOMOS-SPEC-007
    rev. 1.9 §3.7). Escalations need `n` distinct approvers, not `n` distinct keys, because with
    passkeys one person holds several keys and counting keys would let one person satisfy dual
    control. The approver is path-independent (`approver_ambiguous`), so the presenter cannot
    choose who a consent counts for.
  - **Consent by passkey (§4.5).** A WebAuthn assertion whose challenge commits to the consent
    payload, user-verified.
  - **ES256 statements (§3.1, §5.4).** Testimony and in-force statements may be ES256 (NOMOS-SPEC-010).
  - **Currency policy (§5.5).** `record` or `record_or_statement`, declared, with no default.
    `record` is RECOMMENDED because it is the only policy that contains issuer-key compromise
    (R-19 Theorem 9.4).
  - **Ambiguous escalations are refused (step 5b, NOMOS-SPEC-001 amendment 2.3.0).** Vector 30,
    `equal_priority_escalation_withheld`, becomes `equal_priority_escalation_refused`:
    `MALFORMED`, `ambiguous_escalation`. Clause (ii) of §6.2 is unchanged and still governs
    historical verification.
  - **Step 5 order.** Scope admission is decided before the seal (rev. 1.9 §4.7).
  - **Vectors.** Twelve vectors added (31–42). The consent keys of the earlier vectors are
    re-certified with `approver` terms, and every earlier verdict is unchanged except vector 30's.
  - **`open_facts` names only the operands that left a primitive undecided (§6.2).** Both
    implementations also listed a present operand beside an absent one, for example `amount` in
    `amount > approved_limit` when only `approved_limit` was missing. The text already said
    otherwise. Found by the NOMOS-SPEC-009 sandbox, not by the vectors, because no vector compared
    two fields. Vector 43, `two_field_rule_names_only_the_absent_fact`, pins it, and the earlier
    42 vectors are byte-identical.
  - **Breaking.**
    - A 0.5.0 verifier refuses consent keys that carry `approver` (fail closed).
    - A 0.6.0 verifier refuses consent keys that lack one. Migration: re-certify approver keys
      before enabling 0.6.0.

- **0.5.0** — Equal-priority escalations (§6.2, clause (ii)). Found while proving the
  specification's omission-safety property, not by the vectors, the mutants or agreement between
  the two implementations, which shared the gap. Two `escalate` decisions of equal priority that
  name different escalations never outranked each other, so an undecided one did not hold the
  result open: a presenter could withhold the fact behind a dual-approval escalation and have a
  single reviewer's consent authorize the act. An undecided equal-priority escalation naming a
  different escalation now returns `INCOMPLETE`. The first-listed tie-break, which both
  implementations already followed, is now stated. One vector added (30); the 29 earlier
  vectors are byte-identical.
- **0.4.0** — The authority in force (§5.4, step 5a). **Reader-triggered review:** a response to
  Computable Authority Lecture 4.4 ("Somewhere for a No to Go",
  seldondance.substack.com) argued that a
  negative verdict needs operational force at the verifier. That prompted a re-test of the
  lecture's own runtime-authority scenario against this specification, which identified a
  separate gap in version currency: a superseded but unrevoked authority could still be presented
  for a new action, and the Act path did not check NOMOS-SPEC-006 artifact revocation at all. A
  relying party now establishes the version in force at verification time, from its own record or
  from an issuer-signed in-force statement valid for at most a day, and rejects revoked
  artifacts. Superseded versions remain verifiable for historical decisions and cannot authorize
  new actions; holds already authorized are not undone by supersession. New verdicts
  `SUPERSEDED`, `ARTIFACT_REVOKED`, `VERSION_UNVERIFIED`; receipts record `in_force_source`.
  Five vectors added (29); the 24 earlier vectors are byte-identical, and the 0.3.0 reference
  verifier authorizes both the superseded and the revoked case.

- **0.3.0** — Two further ways to silence a deny rule, both found while checking §6.2's
  guarantee against the reference verifier. (1) A present fact of the wrong type made every
  comparison reading it FALSE, so an agent could send an action parameter as a string and evade
  `amount > 50000`; §7.1 now requires a declared `type` for every sourced input and rejects a
  mismatched value as `FACT_TYPE_VIOLATION`. (2) `exists(f)` was always decided, so a block rule
  written `exists(fraud_alert)` on a testimony input was defeated by omitting the statement;
  `exists` of an absent fact is now FALSE only for `action` and `relying_party` inputs and
  UNDECIDED otherwise (§6.2 rule 2). Two vectors added (23): `action_param_wrong_type`,
  `omitted_fact_exists_undecided`. The 0.2.0 reference verifier fails both; the 21 earlier
  vectors are byte-identical. §9: a receipt now MUST record `verified_at` and
  `relying_party_facts`, the two verdict inputs an Act does not carry; without them the
  re-verification §9 promises was not possible whenever the rules read relying-party state.
  §6.2 rule 3: a primitive whose present operands are outside its domain is UNDECIDED, not
  FALSE. §7.1 checks only an input's own value, so `"terms": {"months": "480"}` under an
  object-typed input still made `terms.months > 360` FALSE; the comparison is now undecided and
  the Act INCOMPLETE. Vector `nested_param_wrong_type_undecided` added (24). `open_facts` now
  names fields left undecided for either reason.
  §6 step 1 and §7.1: an Act containing a non-finite number is `MALFORMED`. JSON cannot carry
  NaN or Infinity, but common parsers accept them, and a NaN amount made `amount > 50000` FALSE
  in the reference verifier. Such an Act also has no RFC 8785 form and so no binding digest.

- **0.2.0** — Three-valued evaluation and the `INCOMPLETE` verdict (§6.2): an absent fact is
  undecided rather than false, and an allow or escalate result commits only when every block or
  escalate rule that outranks it is decided. Closes the withheld-fact gap, where omitting the
  testimony that would deny an action left the allow rule standing — including through consent.
  Two vectors added (21); test-vector witnesses now state the absence of a 90-day delinquency
  explicitly. The generator's input, `pub_lending_v1.nomos`, is now committed.
- **0.1.0** — Initial draft.
