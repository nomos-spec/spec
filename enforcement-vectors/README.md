# NOMOS-SPEC-012 enforcement-point vectors

`vectors.json` tests the parts of [NOMOS-SPEC-012 0.2.0](../spec/NOMOS-SPEC-012.md) that can be decided
exactly. Compare every field of each case's `expected`, exactly. Run the two checkers:

```bash
PYTHONPATH=python python3 enforcement-vectors/check.py enforcement-vectors/vectors.json   # the Python reference
node enforcement-vectors/check.mjs enforcement-vectors/vectors.json                       # written separately
python3 enforcement-vectors/generate.py | cmp - enforcement-vectors/vectors.json          # reproducible
```

## Sections

| Section | Cases | Spec | Input | `expected` |
|---|---|---|---|---|
| `call_digests` | 9 | §4.2 | `tool`, `args` | the call digest, lowercase hex |
| `audit_hashes` | 5 | §6 | `artifact_seal_hash`, `tool`, `inputs`, `verdict`, `rule`, and `binding_digest` when a binding file produced the facts | the audit hash, `sha256:` + hex |
| `governed` | 6 | §3.1, §5 | `binding_file` (`null` for none), `gateway` (is the enforcement point a gateway), `tool_key` | `governed`, and `mode`: `enforce`, `observe`, or `null` when not governed |
| `approvals` | 18 | §4.3 | the `call`, the `policy` and `artifact` it is evaluated under, the new `evaluation`, the escalation's `required` role and number of people, the `approval`, `now`, and `revoked_since` (the artifact was revoked after the approval was given) | `usable` |
| `decisions` | 31 | §3.2–§3.6, §4.4, §5 | each governing policy's `mode`, its `answer` (a `verdict`, or a `failure`), and for an escalation its `approval` (`none`, `pending`, `usable` or `rejected`, as §4.3 decides it); `fail_open_when_unavailable` | below |
| `setups` | 5 | §3.7 | the computer's setup, the user's, and `user_overrides` (what the user's environment would set) | each policy's `binding`, `service` and the setup it came `from` |

An approval's `approvers` each have an `id` (one person, however many keys), a `kind` (`person`,
`agent` or `api_key`) and their `roles`. Only a `person` holding the required role counts, once per
`id`. Times are ISO 8601 in UTC.

A `failure` is one of the cases in §3.3: `unavailable` (unreachable, timed out, failed or limiting
the rate), `refused` (the policy service refused the request), `unreadable_call` and
`unreadable_setup`.

A decision's `expected`:

- `runs`: whether the call runs.
- `decided_by`: the strictest result among the enforced policies, named after §3.6's list: `denied`
  (a `DENIED` verdict or a rejected approval), `not_completed` (§3.3), `incomplete`, `escalated` or
  `authorized`. `not_governed` when no policy governs the call, and `observe` when every policy that
  governs it is in observe mode.
- `consume`: the policies whose approvals the call consumes, sorted (§4.4).
- `observed`: the policies evaluated in observe mode, sorted; they never stop a call (§5).
- `fail_open_used`: the policies whose unavailability the fail-open option let through, sorted
  (§3.3); each must be recorded as such.

Not covered here, and checked by review: EP-5 (`AUTHORIZED` answers no question of the agent
host's), EP-8 (`ESCALATED` never becomes the host's own prompt), and what the agent is told (§3.8).

`nomos-guard` 1.7's own hashing (`packages/verify`'s `jcs` and `sha256Hex`, used by its gateway and
hook) reproduces every call digest and audit hash here.
