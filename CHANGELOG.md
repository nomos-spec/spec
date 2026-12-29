# Changelog

All notable changes to the NOMOS Protocol specification are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Spec versions follow [Semantic Versioning](https://semver.org/).

---

## [Chain vectors README — erratum; Working Group seat] — 2026-12-26

### Added
- **1OF1 Research joins the Working Group** (`GOVERNANCE.md`). The seat was offered on 2026-12-23 on [#60](https://github.com/nomos-spec/spec/pull/60) for `nomos-verifier`, and accepted there the same day.

### Fixed
- **The chain vectors README counts 78 listed orders, not 91** (`chain-of-trust-vectors/README.md`, rev. 1.9). `vectors-1.9.json` has listed 78 orders across its 37 cases since it was published; only the README's number was wrong. Reported by **1OF1 Research**. No vector or verdict changes.

---

## [NOMOS-SPEC-008 — erratum] — 2026-12-26

### Fixed
- **NOMOS-SPEC-008's status note agrees with its header and its vectors.** It still called the document a Draft and counted forty-three vectors; the document has been Active since 2026-12-23 and `act-vectors/vectors.json` holds 46. The count was reported by **1OF1 Research**, along with the count in §10 corrected on 2026-12-23. No requirement, vector or verdict changes.

---

## [Company name in every specification] — 2026-12-29

### Changed
- The **Authors** line of all 16 specifications and all 14 drafts in `spec/drafts/` names **SafeHaven LLC**, the copyright holder in the licence files, in place of "Safehaven AI Corp.". Editorial only: no requirement, version, status or test vector changes.

---

## [NOMOS-SPEC-012 0.2.0: enforcement-point vectors] — 2026-12-23

### Added
- **`enforcement-vectors/` (74 cases)**, the first vectors for NOMOS-SPEC-012, so an independent implementation can take it out of Draft by passing them: the call digest (9), the audit hash (5), which calls are governed and in which mode (6), whether an approval is usable (18), whether a governed call runs and which approvals it consumes (31) and how a computer's and a user's setups combine (5). The Python reference (`check.py`) and a separately written Node checker (`check.mjs`) agree on every case; the file reproduces byte for byte; `nomos-guard` 1.7's own hashing reproduces every call digest and audit hash. EP-5, EP-8 and the agent's messages (§3.8) are not reachable by vectors and stay review items.

### Changed
- **NOMOS-SPEC-012 0.2.0 (Draft):** the audit hash (§6) is pinned exactly (key names, the outcome's spelling, `null` for no rule, `bindings` absent without a binding file). 0.1.0 named its contents but not its form, so an independent implementation could not reproduce it; the pinned form is the one `nomos-guard` already produces. Two rules 0.1.0 left implicit are stated as `nomos-guard` behaves: a call let through by the fail-open option counts as `AUTHORIZED` for §3.6, and observe mode applies per policy.

---

## [NOMOS-SPEC-007, 008 and 010 — Active] — 2026-12-23 (The Act verified by a stranger)

### Changed
- **NOMOS-SPEC-008 Status: Draft → Active (as of 0.7.0).** The house rule, that a Draft leaves Draft only when a second, independent implementation passes its published vectors, was met for the Act. [`1OF1Research/nomos-verifier`](https://github.com/1OF1Research/nomos-verifier) (Rust, MIT, by 1OF1 Research, merged into the implementations table in [#60](https://github.com/nomos-spec/spec/pull/60)) answers [#32](https://github.com/nomos-spec/spec/issues/32). Its own CI fetches the vector files at commit `9be5dd1`, checks their SHA-256 and passes all 46 Act vectors and all 1,804 derived mutants field for field ([run 51115550188](https://github.com/1OF1Research/nomos-verifier/actions/runs/51115550188)). The revisions 0.8.0, 0.9.0 and 0.10.0 are not covered and stay Drafts.
- **NOMOS-SPEC-007 Status: Draft → Active (as of 1.7.0).** The same implementation passes the 1.7.0 chain-of-trust vectors (14 cases), rev. 1.9 (37) and rev. 1.11 (41) in every listed presentation order, and the rev. 1.10 revocation-source vectors (22) and mutants (349). Rev. 1.12 (dual keys) is not covered; the revisions in `spec/drafts/` remain proposals.
- **NOMOS-SPEC-010 Status: Draft → Active (as of 0.3.0).** The same implementation passes all 71 suite vectors of `vectors-0.3.0.json`, every ML-DSA case included. §6a (0.4.0, dual signatures on detached objects) is not covered and stays Draft.
- What the authors verified, and what rests on the implementer's word: the eight vector files its CI pins are byte-identical to this repository's (SHA-256 recomputed); its test harness runs every case through its own verifier and compares the result with the published `expected`; the run is green. Its independence from the reference implementations is the implementer's own statement, documented in its dated build record (`record/`, 19–22 December); the code was published in one sitting, so that record, not the git history, is the evidence.
- NOMOS-SPEC-008 extends NOMOS-SPEC-001 amendments 2.2.0 and 2.3.0, which remain in `spec/drafts/`; the rules an Act depends on from them are exercised by the vectors that passed. Folding them into NOMOS-SPEC-001 is a separate step.
- NOMOS-SPEC-008 §10 counted 29 and then 42 cases; the file has 46, and §10 now says so.

### Fixed
- **The SPEC-008 mutant recipe is now exact** (`act-vectors/README.md`). It was given only in outline, and two operators (`widen_cert_i`, and `change_param_k` for a non-numeric value) were exact only in `mutants.py`, which a clean-room implementer should not read. Found by **1OF1 Research** while building `nomos-verifier`, and resolved by them from the specification text and the published verdicts. `mutants.json` is unchanged.

---

## [Dual signatures everywhere: SPEC-010 0.4.0, SPEC-004 1.5.0, SPEC-005 1.7.0, SPEC-013 0.2.0, SPEC-014 0.5.0] — 2026-12-05

### Added
- **NOMOS-SPEC-010 0.4.0 §6a:** one rule for dual signatures on every detached signed object. A dual
  key adds `pq_algorithm` and its ML-DSA signature over the same payload; the verifying key decides
  whether both are required; `dual_signature_required`, `pq_level` and `unexpected_pq_signature`
  join §7. RFC-0002 covered seals, certificates, Act statements and revocations; this covers the rest.
- **NOMOS-SPEC-004 1.5.0:** attestations under any classical suite and by dual attester keys.
- **NOMOS-SPEC-005 1.7.0:** signed query statements under any classical suite; a dual key adds
  `pq_algorithm` and `pq_value`.
- **NOMOS-SPEC-013 0.2.0:** the catalogue and the log head under the platform key's suite, dual
  when the platform key is dual.
- **NOMOS-SPEC-014 0.5.0:** registrar keys on P-384 and P-521; dual registrar heads; key entries that
  introduce a dual key and rotations signed by both halves of a dual key.
- `detached-vectors/` (45 cases): the Python reference (`python/nomosprotocol/detached.py`) and an
  independent Node checker agree on all of them; reproducible byte for byte.
- `python/nomosprotocol/registrar.py` verifies registrar logs under every classical suite and dual
  keys; the 34 registrar-log vectors are unchanged and still pass. Python package 0.6.0.

### Changed
- `suite-vectors/check.mjs`'s verifier moved to `suite-vectors/suite.mjs` so the detached checker
  shares it; the 0.3.0 vectors still pass 71/71.

## [Dual signatures: SPEC-007 rev. 1.12.0, SPEC-008 rev. 0.10.0, SPEC-001 amendment 2.7.0, SPEC-006 1.7.0, SPEC-009 0.4.0; RFC-0002 accepted] — 2026-12-03

### Added
- **[RFC-0002](proposals/RFC-0002-dual-signatures.md) accepted.** A key may be dual: an elliptic-curve key and an ML-DSA key held together. Everything it signs carries both signatures, and is accepted only if both verify. Whether a key is dual is fixed by the pinned root or by a certificate its parent signed with both keys, so a missing ML-DSA signature makes an object invalid, never classical. A dual key is always a new key, so nothing signed earlier changes.
- **[NOMOS-SPEC-007 rev. 1.12.0](spec/drafts/NOMOS-SPEC-007-rev-1.12.0.md):**
  - dual roots and dual certificates (`child_pq_public_key_pem` signed into the payload, `pq_algorithm`, `pq_signature`);
  - under a dual root, every key that certifies, seals or revokes is dual, with ML-DSA-87;
  - revocation by either key id;
  - staples, statements and lists by a dual key carry both signatures;
  - `ES384` and `ES512` admitted;
  - six reason codes.
  
  62 vectors in `chain-of-trust-vectors/vectors-1.12.json`: every rev. 1.11 case and 21 dual cases.
- **[NOMOS-SPEC-008 rev. 0.10.0](spec/drafts/NOMOS-SPEC-008-rev-0.10.0.md):** the seal, in-force statements, testimony and consents of an Act carry both signatures when their signer is dual. Passkey consents stay `WebAuthn-ES256`. 13 vectors in `act-vectors/dual-vectors.json`.
- **[NOMOS-SPEC-001 amendment 2.7.0](spec/drafts/NOMOS-SPEC-001-amendment-2.7.0.md):** names every seal suite. An ECDSA seal is checked under NOMOS-SPEC-010 (P1363, low-S). Adds dual seals and published dual keys.
- **[NOMOS-SPEC-006](spec/NOMOS-SPEC-006.md) 1.7.0:** every seal suite can be revoked, by the key that made the seal. Until now only `Ed25519` seals could be. A dual seal is revoked by a statement both halves sign.
- **[NOMOS-SPEC-009](spec/NOMOS-SPEC-009.md) 0.4.0:** `signature_suites`, `dual_signatures` and dual `roots` in the relying-party document.
- **Python reference `nomosprotocol` 0.5.0:**
  - verifies and produces dual keys (`dual_signer`, `certify_signer`, dual seals, statements and revocations);
  - signs `ES384`, `ES512` and ML-DSA.

- **`verify/verify.ts` revocation lists:** statements and lists are checked under their own suite (an institution's ES256 revocation was reported as unconfirmed), and a dual issuer's statement needs its ML-DSA-87 signature.
- **`verify/verify.ts` and `verify/verify.py`:** a seal by a published dual key must carry its ML-DSA-87 signature, and both verify (`--pq-pubkey`, or fetched with `--url`). A seal carrying an ML-DSA signature with no ML-DSA key given is refused.

### Unchanged
- Every existing vector file:
  - `vectors-1.11.json`;
  - `vectors.json`, `multi-authority-vectors.json` and `gate-vectors.json`;
  - the revocation vectors.
- A chain or Act with no dual key verifies exactly as before.

---

## [NOMOS-SPEC-010 0.3.0; RFC-0002 Dual signatures (proposed)] — 2026-12-03

### Added
- **[NOMOS-SPEC-010](spec/NOMOS-SPEC-010.md) 0.3.0:** four signature suites. `ES384` and `ES512` (ECDSA on P-384 and P-521, low-S, P1363), for institutions whose rules require stronger curves than P-256 and Ed25519. `ML-DSA-65` and `ML-DSA-87` (NIST FIPS 204, pure ML-DSA, empty context, RFC 9881 key encoding), so that long-lived objects need not rest only on elliptic curves, which a quantum computer would break. `ES256`, `Ed25519` and `WebAuthn-ES256` are unchanged; each object's specification decides when it accepts the new suites. 71 vectors in `suite-vectors/vectors-0.3.0.json` (every 0.2.0 case, `key_p384` now `suite_key_mismatch`, and 41 new), passed by the Python reference and the independent Node verifier; the 0.2.0 file is unchanged for 0.2.0 verifiers. CI runs Node 24 (ML-DSA in `node:crypto`).
- **Python reference `nomosprotocol` 0.4.0:** NOMOS-SPEC-010 0.3.0 suites; requires `cryptography` 48 or later.

### Fixed
- **`verify/verify.ts` rejected every genuine `ES256` seal:** it verified with Node's default DER encoding, while SPEC-010 signatures are P1363. It now applies SPEC-010 §4 for every ECDSA suite and also verifies `ES384`, `ES512`, `ML-DSA-65` and `ML-DSA-87` seals.
- **`verify/verify.py` crashed on any `ES256` or `RS256` seal** (`TypeError`: no signature algorithm was passed). It now verifies each seal suite by its own rules.
- **[RFC-0002](proposals/RFC-0002-dual-signatures.md) Dual signatures (Proposed):** a key may be dual, an elliptic-curve key and an ML-DSA key held together, so that the objects it signs carry both signatures and are accepted only if both verify. Roots, intermediates, sealing keys and revocation signers under a dual root are dual, with `ML-DSA-87`; passkey consents stay classical until post-quantum passkeys exist. Whether a key is dual is fixed by its signed certificate or pinned root, so removing the ML-DSA signature invalidates an object rather than downgrading it.

---

## [Python reference 0.3.0] — 2026-11-29

### Added
- **`nomosprotocol` 0.3.0 on PyPI:** the Python reference as published now includes `nomosprotocol.budgets` (NOMOS-SPEC-016 0.1.0), which generates and passes the 200 budget vectors. 0.2.0, published on 2026-11-24, predates it. `SPECIFICATIONS` and the package README now state what it is checked against: NOMOS-SPEC-008 0.7.0 with rev. 0.8.0 and rev. 0.9.0, NOMOS-SPEC-009 0.3.0, NOMOS-SPEC-016 0.1.0.

---

## [NOMOS-SPEC-016 Budgets; SPEC-001 amendment 2.6.0; SPEC-009 0.3.0] — 2026-11-29

### Added
- **[NOMOS-SPEC-016](spec/NOMOS-SPEC-016.md) Budgets (Draft 0.1.0):** limits across many acts. A budget is declared once (in the sealed artifact when the institution's text states the limit, or by the relying party), counts the action types it names, per a scope derived from the verified action, per a calendar period in a named time zone chosen by the relying party's own clock, and is charged in the same transaction as the change. Nothing the carrier sends selects the budget, scope or period. Ledgers supply facts (`consumed_before`, `remaining`, `limit`) that rules read with the existing field comparisons (`amount > budget_remaining`), so no arithmetic enters the rule language. Hard budgets refuse with `BUDGET_EXHAUSTED`; advisory budgets count and inform. Holds for two-phase ledgers, reversal, limits across versions, receipts, discovery.
- **[`budget-vectors/`](budget-vectors/):** 200 checks (periods across fixed, quarter-hour and daylight-saving zones, a zone that repeats midnight, one that skips it, one that skipped a day; validity; identity; derivation; facts; digests; 22 ledger sequences), generated from the new Python reference `python/nomosprotocol/budgets.py`, and run by `check.mjs`, a JavaScript implementation written from the specification text alone. Writing it found one rule the text had not stated (one budget mapping two facts to one name), two vectors that did not test what they claimed, and thirteen places where the text left a choice open; all are settled in 0.1.0 as published.
- **[`schema/budget.schema.json`](schema/budget.schema.json)**; `governance.budgets` in the artifact schema; `budgets` in the relying-party document schema.
- **[SPEC-001 amendment 2.6.0](spec/drafts/NOMOS-SPEC-001-amendment-2.6.0.md):** `governance.budgets`. A constraint is a condition over one execution; a limit across executions is a budget, enforced only where executions are committed.

### Changed
- **NOMOS-SPEC-009 0.3.0:** `BUDGET_EXHAUSTED` (409, nonce unrecorded, the same Act may be resubmitted); `NOT_ACCEPTED` also covers an act a budget cannot count; the relying-party document may list its own budgets, never their limits.

### Fixed
- **The `budget` constraint gap disclosed on 2026-09-14.** SPEC-001 §3.7 said constraints of type `budget` "MUST be enforced on every execution" without distinguishing a per-execution limit from a cumulative one, which no stateless evaluator can enforce against a total its caller reports. Amendment 2.6.0 separates them and SPEC-016 defines the cumulative case.

---

## [Licensing: specifications CC BY 4.0, code Apache 2.0, a patent commitment, trademarks] — 2026-11-27

### Changed
- **The repository is licensed in two parts** ([LICENSE](LICENSE)). Specifications, schemas, vectors, examples, papers and documentation stay CC BY 4.0, whose full legal code is now in [LICENSE-SPEC](LICENSE-SPEC). Source code (every `.ts`, `.js`, `.mjs`, `.cjs`, `.py`, `.lean` and `.sh` file: the reference verifiers, CLI, prototypes, scripts, vector generators, conformance runners and Lean proofs) moves to the Apache License 2.0 ([LICENSE-CODE](LICENSE-CODE), [NOTICE](NOTICE)). Code had been under CC BY 4.0, a licence its authors do not recommend for software, and the Python package said MIT. Earlier copies keep the licence they were published under.
- The `nomosprotocol` Python package, the Claude Code marketplace entry and `CITATION.cff` say Apache-2.0 (with CC-BY-4.0 in the citation).

### Added
- **[PATENTS.md](PATENTS.md):** SafeHaven LLC's patent commitment for implementations of NOMOS-SPEC-001 to -015 and later specifications, under the Open Web Foundation Agreement 1.0 (Patent Only), verbatim. CC BY 4.0 excludes patents, so implementers writing from the specification text had no patent assurance. Pending signature.
- **[TRADEMARKS.md](TRADEMARKS.md):** NOMOS Protocol and Computable Authority are trademarks of SafeHaven LLC; what anyone may say without asking (that an implementation implements a named specification), and what needs permission.
- `CONTRIBUTING.md`: contributions are licensed inbound = outbound, with a Developer Certificate of Origin sign-off.

---

## [Papers: the oracle reads the rules itself; an unevaluable artifact is refused whatever the facts] — 2026-11-24

### Added
- **`papers/oracle/OracleExpr.lean`:** the oracle now reads each artifact's own `when` strings (tokenizer, recursive-descent parser, printer, comparison primitives), so it and an implementation read the same text. The generator no longer emits a parallel condition tree; the 5,000 published verdicts were reproduced byte for byte before the generator changed.
- **`papers/oracle/ParsePrint.lean`:** `parse_print`, the parser inverts the printer: every well-formed condition, printed, parses back to itself. Standard axioms. The tokenizer and primitives stay unproved.
- **`oracle-vectors/laws.py`:** fact sets for real sealed authorities. 3,700 over eight authorities (seven sealed Exchange authorities and the EU AI Act Article 5 draft) agree with the model in both references.

### Fixed
- **Python reference (`nomosprotocol.act.evaluate`):** an artifact with a `set` ruling or an undeclared action is refused before evaluation (SPEC-008 §6.0 already required `MALFORMED`, `unevaluable_rules`, whatever the facts). It was refused only when such a rule was reached; the 851-rule EU AI Act listing got a verdict for 48 of 200 fact sets. `act-vectors/mutants.json` regenerated: one derived mutant of `undeclared_action_is_unevaluable` now expects `MALFORMED` (was `DENIED`). No vector, and no specification text, changes.
- **`oracle-vectors/vectors.json`** regenerated: 174 of 5,000 cases are now unevaluable artifacts that must be refused.

## [Papers: the Lean model as test oracle] — 2026-11-24

The proofs are about a Lean model; until now the implementations were checked against each other and the published vectors, never against the model. A bug both shared would pass.

### Added
- **`papers/oracle`:** the model's verdict as an executable. The deciding rule is `pick` (proved the decider) and the gate a Boolean function proved equal to `GateFires` (`gateB_iff`, `verdict_is_model`); standard axioms only. JSON reading and the comparison primitives, which the model leaves abstract, are unproved glue outside the core-only proof libraries.
- **`oracle-vectors/`:** 5,000 random authorities and fact sets with the model's verdict (`generate.py 5000 2026`), the Python reference checked against them, and a generator for any number more. Both references agree on every published case and on 200,000 generated ones; eight faults introduced one at a time into the TypeScript evaluator (gate clauses, authoritative absence, tie position and order, defaults, wrong-kind facts) each fail between 35 and 1,113 published cases (table in `oracle-vectors/README.md`).
- **CI:** a Lean job builds every proof and the oracle, and regenerates `oracle-vectors/vectors.json` byte for byte; the Python job checks it.

No specification text changes.

## [NOMOS-SPEC-008 rev. 0.9.0, Draft] — 2026-11-14 (Intake questions in an Act)

A law encoded whole reads hundreds of facts; the DIFC Data Protection Law reads 271. Under 0.8.0 an ordinary act under it was held `INCOMPLETE` on about 200 facts that have nothing to do with it. Its 12 sealed intake questions decide the same act, but only the query path read them.

### Added
- **`data_contract.gates` defined:** a question, the channel its answer arrives through (`source`), and the facts a "no" settles (`when_false`). A gate named like an input, or covering another gate, is `MALFORMED` (`bad_gates`).
- **Answering in an Act:** the answer is a boolean fact through the gate's channel. A "no" settles the facts it covers before evaluation; a covered fact supplied with another value is refused (`FACT_SOURCE_VIOLATION`, `contradicts_gate`). `INCOMPLETE` names the unanswered questions that would settle its open facts (`open_gates`). Under several laws each law applies its own questions; a name declared as a gate must be declared identically by every carried law that declares it.
- **`act-vectors/gate-vectors.json`** (14 checks, `generate_gates.py`), in CI. `check.py` takes a case's own `local_facts`. The Python reference implements the revision; `vectors.json`, `mutants.json` and `multi-authority-vectors.json` are unchanged.

## [NOMOS-SPEC-008 rev. 0.8.0, Draft] — 2026-11-14 (An Act under several laws)

Under 0.7.0 an Act carries one authority, so an act that NOMOS-SPEC-014 resolves as governed by two laws (a DIFC firm acting in mainland Dubai, under DIFC and UAE data protection law) could be refused but never authorized.

### Added
- **`further_authorities`** (optional): further sealed authorities one Act acts under; testimony, consents and the certificate pool stay shared. The binding digest gains `artifact_hashes` only when it is present, so a one-law Act and every 0.7.0 vector and mutant are unchanged.
- **§6.3 verification under several authorities:** each authority checked as today; each reads only the facts it declares; a fact no authority declares, or two declare differently, is refused; consents counted per authority's own escalation; any deny denies, a missing fact holds the act, a yes needs every law.
- **§6.4 under a resolution:** exactly the governing authorities are evaluated (a carried law that does not govern, and its facts, are ignored); a governing law not carried holds the act (`laws_not_presented`); one the relying party cannot verify is its own gap (`law_not_accepted`).
- **`act-vectors/multi-authority-vectors.json`** (15 checks, `generate_multi.py`), in CI. The Python reference (`nomosprotocol.act`) implements the revision.

## [NOMOS-SPEC-014 0.4.0] — 2026-11-13 (Deferral, and registrars run by the institutions themselves)

SPEC-014 stays Active, as of 0.3.0, on the independent resolver that passed 0.3.0's 23 vectors (entry below). The 0.4.0 additions are Draft until an independent implementation passes the new `vectors.json` (33) and `registrar-logs.json` (34).

### Added
- **Registrars run by the institutions themselves.** A regulator, free zone or company runs
  its own registrar with its own key, and nobody, NOMOS included, is a root:
  - **§2.1:** the signed head names its log, so a head for one log cannot pass as another's. The
    suite is fixed by the key: Ed25519 or ES256, so registrar keys can live in an HSM.
  - **§2.2:** key rotation by a `key` entry that the key it replaces signed.
  - **§2.3:** a registrar's certified scope comes only from a relying party's pin, or from a
    `recognizes` entry naming the delegate's key and log. A delegate's certificate is that edge AND
    the recognizer's own, so delegation never widens (proved in Lean for one edge:
    `delegation_never_widens`, `delegation_unknown_incomplete`; several edges are tested, not
    proved). Recognitions run from their entry until replaced or withdrawn.
    Walks are bounded (8 hops, 32 registrars), and fetches refuse private addresses.
  - **§2.4:** the HTTP binding of a log.
  - **§2.5:** discovery by DNS (`_nomos-registrar.<domain>`) as a hint that never supplies a key.
  - **§8:** five attacks on registrars.
- **Deferral (§3.4).** A registrar whose own log recognizes another over a context raises no
  CONFLICT with it there. Proved in Lean: deferral never removes law, only a registrar's own log can
  waive its precedence, and an undecided edge keeps the resolution INCOMPLETE.
- **Vectors.** `resolution-vectors/vectors.json` has 33 vectors, up from 23:
  - four for deferral;
  - two for recognition windows;
  - four for delegation, including two attacks.

  `resolution-vectors/registrar-logs.json` (34 cases: log, network, discovery) is new, with its
  generator and checker. CI checks it, and checks that it regenerates byte for byte.
- **Python reference:** `python/nomosprotocol/registrar.py` (verify, fold, discovery, world
  assembly), written apart from the TypeScript verifier. Both agree on every case.
- **Implemented in `@nomosprotocol/verify` 1.6.0**, which also implements 0.3.0's context fidelity.

---

## [NOMOS-SPEC-001 Amendment 2.5.0, Draft] — 2026-11-13 (Derived values: classifications and their legal relations)

Found by resealing the EU AI Act. Its Article 55 rules read `gpai_systemic_risk`, a status the law itself determines (Art. 51–52), so the person seeking authorisation supplied the fact that decided which duties applied.

### Added
- **§4.3 classification record**: an `emit` outcome with `event: "classify"` carries `{ variable, value }` and two optional relations:
  - `overrides`: the classifications of the same variable it sets aside. A derogation names what it derogates from.
  - `definition.scope`: these classifications are every way the status arises within the scope named.
- **§4.7 derived values** (producer-side):
  - Effective classifications and overrides that chain.
  - A derogation sets aside only what it names, so Art. 6(3) never reaches an Annex I system.
  - Closed definitions: the law alone decides, and the status is not an input.
  - Presumptions: a stated value counts where the law does not classify otherwise.
  - Compilation into ordinary `when` strings. Recompiling is idempotent, and an extension's unchanged inherited decisions are kept as sealed.
  - What a producer MUST refuse to seal: unrelated disagreeing classifications that can both hold, unknown overrides, and override cycles.
  - Precedence between classifications is never inferred from `priority`.
- **`schema/rule.schema.json`**: the `emit` outcome's `event` and `payload`, including the classify relations.

### Changed
- **§4.1: negation is three-valued.** `not X` holds only when X is false on the facts given. Absent facts beneath a negation are undecided, as under NOMOS-SPEC-008 §6.2. The reference deployment's server read them as false, so an exclusion fired before the fact that decided it was answered. It is fixed there.

No runtime change: sealed conditions remain ordinary `when` strings, and a SPEC-008 verifier ignores the payload relations. Reference tests: `scripts/test-derived-facts.ts` and `scripts/test-eu-legal-answer-key.ts` (a 26-case answer key, unreviewed until a qualified reviewer signs it off) in the reference deployment.

## [SPEC-014 mutant corpus] — 2026-11-14 (Thickening the bar)

### Added
- **`resolution-vectors/mutants.json`** — 773 derived mutants of the 33 vector worlds (22 mutation operators + second-order stacks), each with the expected outcome computed by the reference resolver; self-contained (world, query, expect), pinned to `vectors.json` by SHA-256. Derived, not normative: it tests agreement in bulk, the SPEC-008 mutants pattern, answering the fair criticism that 23–33 hand-written vectors is a thin conformance bar. The 40 `reclose-narrower` mutants operationalize errata [#44](https://github.com/nomos-spec/spec/issues/44)(1): a later same-scope closure narrowing its enumeration — the reference's replacement reading versus accumulation, which no hand-written vector tested.
- Errata issue [#44](https://github.com/nomos-spec/spec/issues/44) opened from the first independent implementation's review cycle, crediting the finders: closure replacement untested by any vector (@SvvBot), "same scope" equality semantics unstated, and conduct on a structurally malformed world unspecified (independent fuzz review, ~20,000 mutated worlds).

---

## [NOMOS-SPEC-014 — Active] — 2026-11-13 (The first Draft exit: a stranger's resolver)

### Changed
- **NOMOS-SPEC-014 Status: Draft → Active.** The house rule — a Draft leaves Draft only when a second, independent implementation passes its published vectors — was met for the first time, two days after the specification was proposed. [`SvvBot/nomos-spec014-resolver`](https://github.com/SvvBot/nomos-spec014-resolver) (Python, standard library only, MIT) pins `resolution-vectors/vectors.json` by SHA-256 (`7dfd2fca…`), passes all 23 vectors by exact `expect` match, reproduces all 8 necessity ablations (C5, C6, C7, C8×4, CF — including context fidelity, published only the day before), and holds order-independence under 10-seed shuffling; green on its own CI (`main` @ `8fca15c`, Python 3.10–3.13). The authors verified independently: vectors byte-identical, implementation read line by line (no answer-matching), architecture distinct from the reference.
- Scope of the independence claim, on the record: the resolution algorithm is an independent construction from the specification text; the SPEC-008 condition evaluator beneath it derives from this repository's published Python reference (`python/nomosprotocol/act.py`) — attribution requested on [#40](https://github.com/nomos-spec/spec/pull/40). That layer belongs to SPEC-008, whose own Draft-exit therefore remains open ([#32](https://github.com/nomos-spec/spec/issues/32)).
- Possible errata candidate raised with the implementer: whether a later same-scope closure replaces or accumulates with an earlier one is underdetermined by the current vectors ([#40](https://github.com/nomos-spec/spec/pull/40) discussion); a distinguishing vector is the fix if confirmed.

---

## [NOMOS-SPEC-014 0.3.0] — 2026-11-12 (Context fidelity: the last self-description)

### Added
- **CF — context fidelity** (`spec/NOMOS-SPEC-014.md` §3.2): a claim MAY mark context fields `witness_required` (field → witness class); a query MAY carry `witnessed` (field → attested classes). A witness-required field whose value arrived unwitnessed (or under the wrong class) is UNDECIDED for that claim's scope — never FALSE — and surfaces in `missing.unwitnessed` as `{ fact, class }`. Rationale: C5 stopped the carrier choosing the law, but the context the scopes evaluate over was still anyone's say-so, and the demand for proof cannot live downstream — a false value deletes the very law whose data contract would have demanded it. The attestation transport is a SPEC-008 witness statement under a SPEC-007-certified key, verified by the caller; this spec governs only when an unwitnessed value may decide.
- **`attack-misdescribed-act`** vector (ablation `CF`) plus two companions (`context-fidelity-witnessed-value-counts`, `context-fidelity-wrong-class`): `resolution-vectors/vectors.json` now holds 23 vectors. §8 gains the fifth attack; what CF does not solve (the witness's own truthfulness — A4, relocated and shrunk) is stated, not hidden.

## [NOMOS-SPEC-015 0.1.0] — 2026-11-12 (Issuance proofs: did the institution decide this sealing)

### Added
- **NOMOS-SPEC-015 (Draft 0.1.0), Issuance Proofs** (`spec/NOMOS-SPEC-015.md`): custody of the sealing key alone authorizes nothing. An organization's constitution K is a sealed artifact whose rules govern its own acts of governance; "seal digest D as version V" is an act evaluated under K (by a conforming SPEC-008 evaluator, three-valued); the issuance proof ι travels detached beside the artifact (the SPEC-004 attestation pattern). Four conditions, each necessary by an attack from genuine keys alone: C9 issuance-as-act (the faithless officer), C10 constitutional currency (the stale constitution), C11 genesis pinning (the self-certified genesis — a complete counterfeit institution, defeated only by the relying party's pin), C12 amendment under the old law (the midnight amendment — a friendlier constitution sealed without its predecessor's quorum binds nobody, transitively). Consents count distinct holders of the named role over exactly the issuance digest — approvals never transplant across seals, constitutions or times.
- **`issuance-vectors/vectors.json`** (14 vectors): the four necessity attacks with enforced AND ablated expectations, plus the consent discipline, prohibitions, INCOMPLETE on missing governance facts, routine carve-outs, and a valid amendment chain.
- Index rows in `spec/README.md` and the README specification table.

Draft, per the house rule: no interoperability claim until an independent implementation passes every vector. The reference implementation (TypeScript, NOMOS platform) runs the vectors, the necessity/independence table and the shuffle determinism check in CI.

---

## [NOMOS-SPEC-007 rev. 1.11.0] — 2026-11-12 (Statement authority comes from the root)

### Changed
- **§3.5: a `claim` or `consent` term may be introduced only on a certificate from the pinned root; below it, it may only narrow one the parent already holds** (`OUT_OF_SCOPE`, `reason_code: "statement_below_root"`). Under rev. 1.8–1.10 a sealing key, which may not testify or consent itself, could certify keys that could, so one stolen issuer key could supply the rules, the facts they read and approvers for any quorum. Found by mechanizing chain resolution in Lean; reproduced against the references first. **Fixed in `@nomosprotocol/verify` 1.5.0**, which refuses chains 1.4.0 accepted.
- **§4.2a: certificates with the same fingerprint are tried in signature order,** so the verdict never depends on presentation order (Part II, Proposition 4). Fixed in `@nomosprotocol/verify` 1.5.0.
- **Vectors:** `chain-of-trust-vectors/vectors-1.11.json` (41 cases, `generate_111.py`); against a rev. 1.10 resolver exactly the four new cases fail. CI checks 1.11; `vectors-1.9.json` stays as the record of rev. 1.9.
- The Python reference and the TypeScript prototype implement both changes.

### Added
- **Proofs** (Lean 4, core only, standard axioms; `cd papers && lake build`): Part II Theorem 8 (completeness under disclosure), Theorem 9 (compromise containment) and Theorem 10 (reproducibility), with the deciding decision shown to exist, be unique and be computed in one pass; Propositions 2–3 (no amplification, complete revocation) and the rev. 1.11 key-purpose rule (`papers/carried-authority/lean/Chain.lean`).

---

## [NOMOS-SPEC-015 0.2.0] — 2026-11-12 (Issuance proofs: consents from certified holders, currency when the seal was made)

### Changed
- **Consents count only from certified holders (§3 step 5, §4).** In 0.1.0 a verifier counted each consent's claimed role, so whoever assembled ι, the faithless officer included, could write the quorum himself, for a seal or an amendment.
- **Currency is judged at the seal time the relying party knows (§3 step 4),** and ι's own time must lie within its bound of that (default 7 days), else `OUT_OF_TIME`. In 0.1.0 currency was judged at ι's own `at`, which the presenter writes, so a backdated ι reached a superseded constitution.
- **Two constitutions with the same in-force time are refused as ambiguous.** 0.1.0's answer depended on presentation order.
- **Vectors: 17 (from 14),** with the role roster at the top level of the file.

### Added
- **`papers/issuance/`:** the decision core mechanized in Lean 4, where all three were found; officer indifference proved for 0.2.0.
- **`papers/carried-authority/lean/Sufficiency.lean`:** Part II's Theorem 7 (sufficiency) and the necessity of each obligation in Lean. **`papers/resolution/lean/Composition.lean`:** Parts II and III end to end. **`papers/lakefile.lean`:** the proofs as one Lake package (`lake build`).

---

## [NOMOS-SPEC-014 0.2.0] — 2026-11-12 (Resolution: a closure must agree with the log, and a log copy has an age)

### Changed
- **Closure agreement (§3.3, C8).** A fresh covering closure must not name law the registrar's chain no longer claims, and every live claim on the context must be named by one; otherwise INCOMPLETE, naming the registrar, the authority and which side failed. In 0.1.0 a closure's age was read but never its list, so a genuine withdrawal hid law while an older closure still named it. A later closure over the same scope, or under the same label, now replaces an earlier one.
- **View age (§3.3, C8).** A relying party resolving against mirrored or cached views must bound their age; an older view is INCOMPLETE. In 0.1.0 a stale copy whose closure was still inside its own bound resolved to superseded law.
- **§8 restated.** C6 prevents wrongful refusal (an added authority never causes a wrongful commit); the C7 attack is membership judged at a stale instant; containment is attribution: hiding law requires a signed closure that omits it.
- **Vectors: 20 (from 16).** The zombie vector judges membership at `ablate_at`; new vectors for a withdrawal under a closure, a stale view, a claim no closure names, and overlapping closures that agree.

### Added
- **`papers/resolution/`**: a mechanized model of the resolver and the combined verdict in Lean 4 (core only, standard axioms), which is where both 0.1.0 gaps were found.

---

## [NOMOS-SPEC-014 0.1.0] — 2026-11-11 (Resolution: which authorities govern an act, and is that all)

### Added
- **NOMOS-SPEC-014 (Draft 0.1.0), Resolution** (`spec/NOMOS-SPEC-014.md`): the function before every other specification — `R(context, t)`, the applicable set of authorities for an act, with evidence of completeness relative to the relying party's pinned registrars. Four entry kinds (`applies`, `recognizes`, `closed`, `superseded`) on NOMOS-SPEC-013's chain discipline; scope predicates in NOMOS-SPEC-008's condition grammar, three-valued through any conforming SPEC-008 evaluator; four conditions (C5 resolution independence, C6 claim authority, C7 currency, C8 closure or silence), each necessary by an attack from genuine artifacts alone; three results (RESOLVED incl. provably-empty under closure, CONFLICT surfaced never machine-ordered, INCOMPLETE named never permission); the strict cross-authority combination preserving every escalation by name.
- **`resolution-vectors/vectors.json`** (16 vectors): the happy paths and the four necessity attacks — applicability hiding, jurisdiction squatting, the zombie authority, the starved resolver with its stale-closure arm — each carrying both the enforced expectation and the ablated one.
- Index rows in `spec/README.md` and the README specification table.

Draft, per the house rule: no interoperability claim until an independent resolver passes every vector. The reference implementation (TypeScript, NOMOS platform) runs the vectors, the necessity/independence table and the shuffle determinism check in CI.

---

## [Repository] — 2026-11-10 (Every specification in one folder; every vector checked on every change)

No specification text changes in this entry.

### Changed
- **All thirteen specifications are in `spec/`**, whatever their status. NOMOS-SPEC-008 to 013 moved from `spec/drafts/`; each old path keeps a short pointer to the new one, so existing links still lead somewhere. `spec/drafts/` now holds only proposed amendments (SPEC-001 2.2.0, 2.3.0, 2.4.0) and revisions (SPEC-007 1.8.0, 1.9.0, 1.10.0). `spec/README.md` indexes them.
- **README rebuilt around one specification table** (title, status, version, the vectors that check it), a start-here table by reader, a one-minute offline try, the implementations and what each passes, and the conformance commands. The per-specification walkthroughs moved, unchanged apart from corrected counts, to `docs/overview.md`. The SDK example now starts from `act()` and `npx @nomosprotocol/cli dev`, the published SDK's starting point for Acts. The confidence-tier table now matches NOMOS-SPEC-001 §5 (`compiled` / `proven` / `sovereign`); the previous one listed registry listing gates as if they were protocol tiers.
- **Counts corrected from real runs:** NOMOS-SPEC-008 0.7.0 has 46 vectors (48 checks with the two non-finite cases) and 1,804 derived mutants, on which the Python reference and `@nomosprotocol/verify` agree; README, IMPLEMENTING.md and `act-vectors/README.md` said 43 and 1,693.
- **CI checks everything published.** Added: SPEC-007 rev. 1.9 and rev. 1.10 vectors (Python and the TypeScript prototype), SPEC-010 vectors (Python, the independent Node verifier, the prototype), SPEC-005 signed query statements, SPEC-009 certificate selection and the 17-check runner against the reference relying party, the SPEC-001 conformance suite, example seals verified with the test key by both verifiers, every generator reproducing its committed vector or mutant file byte for byte, every relative link and heading anchor resolving, and both spec indexes agreeing with each specification's own Status and Version.
- **CONTRIBUTING:** what Draft and Active mean (NOMOS-SPEC-007 onward stay Drafts until an independent implementation passes their vectors), and a re-seal step that works: `scripts/seal-example.mjs` (the documented `verify.py --key` command only verifies).

### Added
- `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `CITATION.cff`, a pull-request template, issue-template contact links (implementation reports, questions, security), `scripts/check-links.mjs`, `scripts/check-spec-index.mjs`, `scripts/seal-example.mjs`.

### Removed
- `python/python`, a symbolic link committed by mistake that pointed at a path on one author's machine.

## [NOMOS-SPEC-005 1.6.0, Draft] — 2026-11-10 (A transcript you can rely on without trusting the runtime)

### Added
- **§2.4 Signed statement (RECOMMENDED).** `audit_hash` shows a transcript's fields agree; it never showed who wrote them, since whoever holds the store can recompute it. A runtime signs, when it answers, a statement of the decision (artifact and seal, the facts as kept after redaction, verdict, outcome code, deciding rule, open higher-priority count, a digest of the full evaluation, evaluator version, time) with a key it publishes, stores it exactly as signed, and returns it as `signature`. A holder checks the hash, that each shown field agrees with the statement, and the signature, with the published key alone. Transcripts minted before signing stay unsigned (`signature: null`) and are never signed afterwards. `evaluator_version` changes whenever the same facts could get a different verdict or deciding rule. Seven test vectors with a dependency-free checker (`query-statement-vectors/`); the NOMOS platform passes all seven.
- **§6:** a transcript with only `audit_hash` MUST NOT be presented as verified.

## [NOMOS-SPEC-013 0.1.0, Draft] — 2026-11-07 (A registry nobody has to trust)

### Added
- **NOMOS-SPEC-013, Authority Registries (new).** How a registry of sealed authorities publishes what it offers so that relying on it doesn't mean trusting its database. A **catalogue** at `/.well-known/nomos-authorities`, signed with a platform key over the JCS of everything but the signature, naming the log head it reflects; its base comes from configuration, never the request. An append-only **log** of every listing, withdrawal, attestation and revocation, each entry hash-chained to the last, with a signed head: a client that kept an earlier head checks the log still extends it. **Standing** (compiled, published, issued) is reported apart from **evidence** (what a NOMOS-SPEC-008 relying party can evaluate, structural findings, unconditional rules), and `issued` is never inferred from a key alone. A caller **says who is asking** (`X-Nomos-Agent` / `-Acts-For` / `-Purpose`, or a `caller` object): recorded outside the transcript's audit hash; test queries answered and sealed but kept out of public history and counts; a declared organisation never shown, an API key's account only if the caller asks to be named. **Finding** an authority from a plain description, and **requesting** one that isn't listed (counted once per asker, undercounting rather than overcounting; only reviewed titles shown to people). One implementation (the NOMOS Exchange, with a zero-dependency log verifier); no interoperability claim until a second exists.

## [NOMOS-SPEC-011 0.1.0, Draft; NOMOS-SPEC-012 0.1.0, Draft] — 2026-11-07 (Checking each call where an Act isn't verified yet)

Most agents reach their tools through a gateway or their host's own pre-tool hook, not through a system that verifies Acts. These two drafts specify that path, from the reference deployment's `nomos-guard` 1.6 (gateway approvals) and 1.7 (agent hooks for Claude Code and Cursor).

- **NOMOS-SPEC-011, Tool Bindings (new).** A reviewed file saying which tool argument is which fact a policy reads (`amount_cents` × 0.01 → `loan_amount`). A fact only comes from an argument: no constants or defaults, and unknown settings are refused, not ignored. Only bound facts reach the policy, so an agent can't add `kyc_status: "verified"` to a call. A missing argument or an unlisted value stays undecided (NOMOS-SPEC-008 §6.2). Paths never reach into arrays. Unreviewed files are for observe mode only. A digest of the normal form is recorded with each decision.
- **NOMOS-SPEC-012, Enforcement Points (new).** What a gateway or agent hook must do to call itself NOMOS-enforcing:
  - leave ungoverned calls alone, and fail closed on everything else that can't be checked;
  - hold on `INCOMPLETE`, and never answer the host's own prompts on `AUTHORIZED`;
  - with several policies, the strictest wins;
  - an organisation's setup can't be loosened or redirected from the user's settings;
  - `ESCALATED` never becomes the host's "allow?" prompt; approvals are bound to a call digest, re-evaluated, given by people holding the role, used once and refused after revocation;
  - observe mode is recorded as such.

  A table says what each kind of enforcement point can and can't guarantee: checking calls is not containment. One implementation, so no interoperability claim.
- **`binding-vectors/` (new):** 50 vectors (31 files, 19 calls), computed by the TypeScript implementation in `@nomosprotocol/sdk` and checked by the new Python reference, `nomosprotocol.bindings`. Both pass all 50; CI runs the Python check.
- **`.claude-plugin/marketplace.json` (new):** this repository is the Claude Code marketplace for the reference agent hook. `claude plugin install nomos --marketplace nomos-spec/spec` installs `nomos-guard` from npm, which carries the plugin. The repository holds only the catalogue entry, no program.

## [NOMOS-SPEC-008 0.7.0, Draft; NOMOS-SPEC-001 Amendment 2.4.0, Draft] — 2026-11-03 (Obligations; comparisons between two fields)

Found by running a client journey end to end: a policy compiled in the reference Studio, sealed, and enforced through Acts.

- **SPEC-008 §6.0 (new): rulings and obligations.** A decision whose outcome is `emit`, or `action` naming an action declared in `execution.actions` (SPEC-001 §3.8, §4.3), is an obligation. It takes no part in evaluation or resolution and may be reported. `set`, an undeclared `action` (possibly a ruling in the wrong form, such as `action_name: "route_to"`) and undefined types still make the artifact `MALFORMED` (`unevaluable_rules`). Before, any `emit` or `action` decision made the artifact unevaluable, refusing every Act under an authority that also logs or reports.
- **SPEC-001 Amendment 2.4.0: comparisons between two fields.** A single unquoted identifier on the right-hand side is a field reference (`amount > budget_remaining`). It is undecided when absent and named among missing inputs. String constants are quoted. The reference deployment's server read it as a string literal, so `can()` and an Act disagreed on the same artifact. Both now agree.
- **Vectors:** `obligation_takes_no_part_in_resolution`, `set_outcome_is_unevaluable` and `undeclared_action_is_unevaluable` (46 vectors). The Python reference (`nomosprotocol.act`) and `@nomosprotocol/verify` both pass all of them.

## [Repository] — 2026-10-27 (The Python reference becomes the `nomosprotocol` package)

### Changed

- **One Python implementation.** `python/nomos/` is renamed `python/nomosprotocol/`, because an
  unrelated `nomos` project already exists on PyPI. The NOMOS-SPEC-008 verifier moves from
  `act-vectors/act_verify.py` into `nomosprotocol/act.py`; `act_verify.py` re-exports it, so
  every script and specification reference keeps working. Every vector file and every generator
  output is byte-identical after the move: act 45/45, rev. 1.9 37/37, suites 30/30, rev. 1.10
  22/22, and 1,693 mutants regenerated unchanged.

### Added

- **`python/pyproject.toml`: the `nomosprotocol` package (0.1.0).** It contains the reference
  verifiers plus a developer layer:
  - `accept()`: a relying party for WSGI and ASGI, with a memory store and `postgres_store()`;
  - `act()`: the carrier, standard library only;
  - `witness()` and `issuer()`;
  - signing helpers, and NOMOS-SPEC-009 0.2.0 certificate presentation.
  Requires `cryptography>=43`: verifying works on 42, but signing needs deterministic ECDSA, which
  43 added (checked in fresh environments on 42, 43 and 44). `postgres_store(pool.connection)` takes
  a connection context-manager factory and never closes a pooled connection.
  The behaviour is the same as `@nomosprotocol/sdk`'s, including two properties: a lost race reads
  its receipt only after its own transaction ends, and revocations that cannot be read are
  refused with 503.
- **Tests.**
  - `python/tests/test_sdk.py` (23): a whole Python world over HTTP, the selection vectors, and 20
    concurrent duplicates committing exactly once on the memory and Postgres stores.
  - `python/tests/conformance_rp.py`: the SPEC-009 runner passes 17/17 against it.
  - `python/tests/interop_sandbox.py`: the Python carrier against the JavaScript sandbox, 5/5,
    escalation and approval included.

---

## [NOMOS-SPEC-007 rev. 1.10.0, Draft] — 2026-10-27 (Revocation a relying party can check)

### Fixed — found building revocation tooling for KMS-held keys

- **Forged-parent revocation (security).** §5.1 counted a statement whose signer "certified
  `revoked_kid` in some certificate the verifier can check". Anyone could mint a key, sign a
  certificate for someone else's public key, and revoke it. Now (§5.1a) the signer must be reached
  from the relying party's own root and must really have signed a certificate for what it revokes.
- **Certificate revocation had no wire form.** §5.4 revoked by fingerprint, but statements had
  only `revoked_kid`. The reference platform put fingerprints in that field and never published
  them. `revoked_fingerprint` now has its own field and payload; the key payload is unchanged.
- **Ed25519 only.** Rev. 1.9 let a P-256 key in a KMS certify keys, but it could never revoke them.
  Statements and lists may now be `ES256`.
- **Lists no relying party could authenticate.** A list's date now counts only when its signer is
  reached from the root and is not itself revoked. Lists carry the certificates that make their
  statements checkable.

### Added

- §5.1a and §5.3a: one deterministic procedure, with ignored statements reported by reason.
  Revocations accumulate: a revoked parent's earlier statements keep counting, so no revocation
  is undone by a later one.
- §5.6: a relying party whose revocation knowledge is older than its maximum age refuses to
  commit (SPEC-009: 503 and Retry-After), and never reads a failed fetch as "nothing revoked".
- `chain-of-trust-vectors/revocation-vectors-1.10.json` (22 hand-written cases),
  `mutants_revocations.py` → `revocation-mutants-1.10.json` (349),
  `python/check_revocations.py`, and `verify_revocation_list` in `python/nomosprotocol/chain.py`.

### Migration

- The reference platform must re-sign its certificate revocations as `revoked_fingerprint` and
  publish them. It should also publish per-issuer lists signed in each issuer's own hierarchy;
  its platform-key aggregate list keeps its statements but establishes no date for org roots.

---

## [NOMOS-SPEC-009 0.2.0, Draft] — 2026-10-27 (Certificate presentation)

### Fixed — found by design review

- **The bug.** Under 0.1.0 a carrier presented the issuer document's whole `key_certs` as
  `authority.key_certs`. An Act may carry at most 20 certificates (SPEC-007 §4.5, SPEC-008 §6
  step 1). An institution that certifies a dozen approvers, each with an enrolment key and a
  passkey, passes 20, and every Act it issues becomes `MALFORMED` (`chain_over_length_cap`). The
  limit is right; presenting the whole pool was not.
- **The fix (§6.5).** A carrier presents exactly the closure of its available certificates over
  the keys the Act relies on: the seal's key, each witness's and each approver's. The closure is
  a function of the certificates and the Act, so two carriers present the same set (carrier
  indifference holds). It includes every path to a relied-on key, so a relying party still
  evaluates all of them (SPEC-008 §4.4). A closure over 20 is reported, never truncated.

### Added

- **Chains with statements (§4, §5).** A witness may return `key_certs` with its testimony, and an
  approver with its consent. The issuer document no longer needs to list every person the
  institution certifies; it lists the sealing keys' certificates and may hold more than 20.
- `schema/nomos-issuer.schema.json`: `key_certs` no longer has `maxItems: 20`, which encoded the
  0.1.0 assumption that the pool is what an Act presents.
- `submission-vectors/selection.json` and `selection.mjs`: 7 cases, including a 32-certificate
  pool, a key with two parents, a cycle, chains returned with statements, and a closure over 20.

### Unchanged

- Relying parties. They verify whatever set is presented, so nothing in SPEC-008 changes.

---

## [Repository] — 2026-10-26 (Implementation status)

### Changed

- **The hosted platform implements rev. 1.9.** Its Act and chain verification now run on
  `@nomosprotocol/verify`, which passes all 37 rev. 1.9 cases in every listed order, all 43
  SPEC-008 vectors, all 30 SPEC-010 vectors, and agrees with the Python reference on all 1,693
  mutants. The known gap recorded under rev. 1.9 below, that the platform selected paths without
  regard to scope, is closed. The revision's own §8.2 text is left as published.
- README, `act-vectors/README.md`, `chain-of-trust-vectors/README.md` and
  `submission-vectors/README.md` brought up to SPEC-008 0.6.0 (43 vectors, 1,693 mutants),
  SPEC-009 0.1.0 and SPEC-010 0.2.0.
- `submission-vectors/`: the reference relying party and `accept()` are described as written
  separately on the same verifier, which is what they are. They test the submission binding
  independently of each other, not the verifier.

---

## [NOMOS-SPEC-009 0.1.0, Draft; NOMOS-SPEC-008 0.6.0 errata] — 2026-10-26 (Discovery and submission)

### Added

- **NOMOS-SPEC-009, Discovery and Submission** (new, Draft). Implements RFC-0001 change 8.
  - Relying-party, issuer and witness documents at `/.well-known/nomos-relying-party`,
    `/.well-known/nomos-issuer` and `/.well-known/nomos-witness`. They are hints, never inputs:
    the relying party evaluates the Act alone and generates its own document from the
    configuration its verifier enforces, so a false document can make an Act fail, never succeed.
  - The statement request (a carrier asks a witness for testimony) and the approval request (a
    carrier asks an approver for consent over one exact Act).
  - The submission binding: `application/nomos-act+json`, one status per verdict (201, 202, 422,
    403, 409 with the stored receipt, 400; 415 and 413 for transport), `NOT_ACCEPTED` for an
    authority or action type the relying party does not take.
  - The nonce as idempotency key; an escalated Act resubmitted unchanged with consents while
    unexpired; the commit rule in one transaction.
- `schema/nomos-relying-party.schema.json`, `nomos-issuer.schema.json`, `nomos-witness.schema.json`.
- `submission-vectors/`: `status.json`, a test profile, `run.mjs` (17 HTTP checks against any
  relying party, in any language) and a reference relying party.

### Fixed (SPEC-008 0.6.0 reference verifier)

- **`open_facts` (§6.2)** named a present operand beside an absent one, for example `amount` in
  `amount > approved_limit` when only `approved_limit` was missing. Both implementations did it;
  the text already said otherwise. Found by the SPEC-009 sandbox, not by the vectors, because no
  vector compared two fields. Vector 43, `two_field_rule_names_only_the_absent_fact`, pins it; the
  42 earlier vectors are byte-identical and the mutants were regenerated (1,693). Recorded in
  SPEC-008's own changelog.
- **Act window (§5.1).** `act_verify.py` takes the relying party's own configured maximum window
  (default 300 seconds), as §5.1 already allowed, so a relying party that commits under human approval
  can leave a person time to approve.

---

## [NOMOS-SPEC-010 0.2.0, Draft] — 2026-10-26 (Ed25519 key validity)

### Fixed — found by differential testing

- **The bug.** Under the Ed25519 identity key, the signature `(R = identity, S = 0)` verifies
  against every message. OpenSSL, and therefore the Python reference and Node, accepted it.
  @noble/curves, used by `@nomosprotocol/verify`, rejected it. Two conformant verifiers disagreed
  about whether a signature was genuine.
- **The fix.** §3.1 now requires an Ed25519 public key to be canonical, on the curve and not of
  small order, checked at key load (`invalid_key`).
- **Coverage.** Three vectors were added. The Python reference, the independent Node verifier
  (BigInt decoding), the spec's TypeScript prototype and `@nomosprotocol/verify` (noble strict
  decoding) all pass all 30. Valid keys and their key ids are unchanged.

---

## [NOMOS-SPEC-008 0.6.0, Draft; NOMOS-SPEC-001 amendment 2.3.0] — 2026-10-26

Implements RFC-0001 changes 4–7.

### Changed

- **Consents are counted by person (SPEC-008 §4.4).** Consent keys must carry an `approver` term
  (SPEC-007 rev. 1.9 §3.7). An escalation needing `n` consents needs `n` distinct approvers.
- **The approver cannot depend on the path.** Every admitted path to an approver key is
  evaluated. If they disagree on `approver`, the consent is `CONSENT_INVALID`
  (`approver_ambiguous`), so the presenter cannot choose who a consent counts for.
- **Ambiguous escalations are refused (SPEC-001 amendment 2.3.0, SPEC-008 step 5b).** Two
  `escalate` decisions of equal priority that name different escalations cannot be sealed. For a
  new authorization such an artifact is `MALFORMED` (`ambiguous_escalation`). This adopts option
  (b) of R-19 §7.5. Vector 30 now expects this.

### Added

- **Consent by passkey (§4.5).** A WebAuthn-ES256 assertion, with a challenge committing to the
  consent payload, user-verified.
- **ES256 testimony and in-force statements (§3.1, §5.4).**
- **Currency policy (§5.5).** `record` or `record_or_statement`, declared per authority, with no
  default. `record` is RECOMMENDED, because it is the only policy under which issuer-key
  compromise authorizes nothing new (R-19 Theorem 9.4).
- **Vectors 31–42.**
  - Earlier consent keys are re-certified with `approver` terms; every earlier verdict is
    unchanged except vector 30's.
  - The 0.5.0 verifier fails closed on all the re-certified consent keys.
  - A single-rule mutant for each new rule fails exactly its own vector: counting keys, no
    ambiguity check, no ambiguous-escalation check, record policy ignored, approver not required.

### Breaking

- **Approver terms, both directions.** A 0.5.0 verifier refuses consent keys carrying `approver`,
  and a 0.6.0 verifier refuses consent keys without one. Re-certify approver keys before enabling
  0.6.0.
- **Ambiguous escalations.** Authorities with the pattern are refused for new authorizations.
  None of the platform's 139 repository artifacts, 5 public demonstration authorities or EU AI
  Act authority contains it.

---

## [NOMOS-SPEC-007 rev. 1.9.0, Draft] — 2026-10-26 (Scope-aware resolution, suites, approvers)

### Changed

- **Scope-aware path selection (§4.2a step 4).** A candidate path whose effective scope does
  not admit the purpose of the resolution is a failed candidate, and the next one is tried.
  This closes the wrongful refusal R-19 §5.6 found, where a valid extra certificate turned an
  authorization into `OUT_OF_SCOPE`. Propositions 2–4 of R-19 still hold, now per candidate path.
- **Normative check order and outcomes (§3.3, §4.4).** Every failure has one decision and one
  reason code, so two verifiers report the same failure for the same presentation.
  - A malformed scope is `OUT_OF_SCOPE` (`malformed_scope`). The two earlier implementations
    disagreed.
  - The seal is checked once, after the path is chosen. That is sound because the resolved key is
    the same on every candidate path. `OUT_OF_SCOPE` is therefore decided before `SEAL_INVALID`.

### Added

- **Signature suites.** Certificates, staples and seals may be Ed25519 or ES256, and certified
  keys may be Ed25519 or P-256 (NOMOS-SPEC-010). Certificate fingerprints are unchanged.
- **`suite` dimension (§3.6).** A key without a `suite` term never signs `WebAuthn-ES256`, and
  `WebAuthn-ES256` stands alone in any set, so an enrolled passkey can approve and do nothing
  else.
- **`approver` dimension (§3.7).** One opaque person identifier, narrowed by equality, admitted
  only on consent keys. NOMOS-SPEC-008 0.6.0 will use it to count consents by person.
- **`python/nomos/`**, one Python package (`jcs`, `suites`, `chain`) shared by the SPEC-007,
  SPEC-008 and SPEC-010 references and the SPEC-001 offline verifier. It replaces four live
  copies of JCS and two of chain resolution. The frozen evidence scripts under
  `papers/carried-authority/` keep their own copies, unchanged, so the paper's results stay
  reproducible as published.
- **`chain-of-trust-vectors/vectors-1.9.json`**: 37 cases with hand-written expectations, each run
  in every presentation order it lists (91 resolutions). The Python reference and the TypeScript
  prototype, updated from its 1.7.0 walk, pass all of them. On every artifact verdict in both
  vector files they agree on nine fields.

### Fixed

- **Canonicalization.** `verify/verify.py`, the SPEC-001 offline verifier, had its own copy of JCS.
  It wrote `4.0` as `4.0` and `1e-7` as `1e-07` and escaped non-ASCII keys, so it computed a
  different hash from the sealer for any artifact containing such a value, and reported a genuine
  seal as tampered. This is the class of defect R-19 Theorem 10 names. It now uses
  `python/nomos/jcs.py`, which matches ECMAScript number output on 30,000 floats. The verdicts on
  the repository's examples are unchanged.
- The 1.7.0 vector generator emitted seals with `algorithm` instead of SPEC-001's
  `signature_algorithm`. Fixed at the generator and regenerated; only that field changed.
- The TypeScript prototype still implemented the 1.7.0 root-first walk, so the 1.8.0 ordering fix
  had never reached SPEC-007's own reference. It is now target-first and scope-aware.

### RFC-0001 errata (recorded in the revision)

- Suite names are spelled exactly as in the registry (`suite:WebAuthn-ES256`).
- `WebAuthn-ES256` must stand alone in a suite set.
- The consent key MUST carry an `approver` term. This rule is enforced by NOMOS-SPEC-008 0.6.0,
  together with the counting rule it serves.

### Known gap

- The hosted platform's verifier implements rev. 1.8 and selects paths without regard to scope. It
  can refuse where rev. 1.9 allows; it cannot wrongly allow.

---

## [NOMOS-SPEC-010 0.1.0, Draft] — 2026-10-26 (Signature Suites)

### Added

- **NOMOS-SPEC-010, Signature Suites** (new, Draft): a closed registry of three suites, `Ed25519`,
  `ES256` and `WebAuthn-ES256`, defined once for every NOMOS specification that verifies a
  signature. Adopted by RFC-0001 so that keys conferring authority can stay in their holders'
  custody: KMS and HSM products universally support P-256, and approvers sign with passkeys.
- Canonical keys are fixed byte for byte (§3.1); ES256 signatures are P1363 and low-S (§4);
  WebAuthn assertions must bind the exact payload through the challenge and must be
  user-verified (§5).
- `suite-vectors/`: 27 deterministic vectors, the Python reference, and an independent Node
  verifier. Both pass all 27.

### Found while implementing

- The first draft defined canonical keys as "decode, re-encode and compare". Node and Python
  re-encode a compressed P-256 point differently, so two conformant verifiers disagreed on whether
  a key was valid. §3.1 now states the exact bytes.

---

## [NOMOS-SPEC-008 0.5.0, Draft] — 2026-10-22 (Equal-priority escalations)

### Why — found by proof

Proving the specification's omission-safety property (nothing commits that the true facts would
refuse, or would route to different approvers) against the reference verifier exposed a gap that
the 29 vectors, the 729 derived mutants and agreement between the two implementations all missed:
both implementations shared it.

### Fixed (normative, security)

- §6.2 clause (ii): an UNDECIDED `escalate` decision at the deciding decision's priority, naming a
  different `escalation_id`, now returns `INCOMPLETE`. Previously neither of two equal-priority
  escalations outranked the other, so a presenter could withhold the fact behind the stricter one
  (e.g. two senior approvers) and have the weaker one's approvers (one reviewer) authorize the act.
- §6.2: the first-listed tie-break between equal-priority decisions of equally ranked outcomes,
  which both implementations already followed, is stated.

### Added

- Vector 30, `equal_priority_escalation_withheld`. The 0.4.0 verifier returns `AUTHORIZED`; 0.5.0
  returns `INCOMPLETE` naming `R16` and `days_since_delinquency`. The 29 earlier vectors are
  byte-identical; `check.py` passes 32/32.

---

## [NOMOS-SPEC-008 0.4.0, Draft] — 2026-10-08 (The authority in force)

### Why — reader-triggered review

A response to Computable Authority Lecture 4.4, "Somewhere for a No to Go"
(seldondance.substack.com), argued that a negative verdict needs operational force at the
verifier. That prompted a re-test of the lecture's own runtime-authority scenario ("the policy
version changed on Wednesday") against this specification. The re-test identified a separate gap:
a superseded but unrevoked authority could still be presented for a new action, and the Act path
did not check NOMOS-SPEC-006 artifact revocation at all.

### Changed (normative)

- §5.4 (new), step 5a: the relying party establishes that the artifact is the version in force at
  verification time — from its own record, or, without one, from an issuer-signed in-force
  statement valid for at most 86,400 seconds — and rejects an artifact its revocation source
  lists. New verdicts `SUPERSEDED`, `ARTIFACT_REVOKED`, `VERSION_UNVERIFIED`.
- §5.4 separates historical verification (was this version valid for a decision at t?) from new
  authorization (may this version authorize an action at t?). Superseded versions stay valid for
  the first and are refused for the second; revoked versions are refused for both. A hold already
  authorized is not undone by supersession.
- §9: receipts record `in_force_source`. §11.8 (new): revocation is not supersession.

### Vectors

29 cases (was 24): `superseded_version_presented`, `revoked_authority`,
`in_force_statement_accepted`, `in_force_statement_stale`, `no_in_force_evidence`. The 24 earlier
cases are byte-identical; the 0.3.0 reference verifier authorizes both the superseded and the
revoked case. Vector files gain a top-level `in_force` record; a case MAY carry
`revoked_artifacts`.

---

## [NOMOS-SPEC-008 0.3.0, Draft] — 2026-10-07 (Two more ways to silence a deny rule)

### Why

Checking §6.2's guarantee — an agent cannot gain authorization by what it leaves out — against the
reference verifier found two inputs that defeat a deny rule without omitting anything §6.2 covered:

1. **Type confusion.** A present fact of the wrong type made every comparison reading it FALSE.
   An agent controls the action's parameters, so `"amount": "300000"` made `amount > 50000` false
   while a relying party that coerces the string would commit $300,000.
2. **`exists()` on a withheld statement.** `exists(f)` was always decided, so a block rule written
   `exists(fraud_alert)` on a testimony input was defeated by leaving the statement out — the
   withheld-fact gap 0.2.0 closed, reopened through one operator.

### Changed (normative)

- §7.1 (new): every input with a `source` MUST declare a `type`; a present fact whose value does
  not have that type rejects the Act as `FACT_TYPE_VIOLATION` (step 7). `null` is absence, not a
  type error. Unknown or missing type fails closed.
- §6.2 rule 2: `exists(f)` of an absent fact is FALSE only when `f`'s source is `action` or
  `relying_party` — the channels where absence is authoritative — and UNDECIDED otherwise.
- §6 step 7, §10, §11.6 and new §11.7 updated to match.
- §9: a receipt MUST record `verified_at` and `relying_party_facts`. They are the two inputs to
  the verdict an Act does not carry, so without them §9's promise — any third party can re-run
  verification and reach the same verdict — failed whenever the rules read relying-party state.
- §6.2 rule 3 (new): a primitive whose present operands are outside its domain (ordering on
  anything but two numbers or two strings, `==` across JSON types, `between` on a non-number,
  `matches` on a non-string, `in`/`contains` on a non-scalar, a bare non-boolean) is UNDECIDED,
  not FALSE. §7.1 inspects only an input's own value, so a wrong-typed field inside an
  object-typed parameter still silenced a deny rule. With rule 3 the omission guarantee no
  longer depends on the type check. `open_facts` names fields left undecided for either reason.
- §6 step 1, §7.1: an Act with a non-finite number (NaN, Infinity) is `MALFORMED`
  (`not_canonicalizable`), and `number`/`integer` mean finite. Not valid JSON, but Python's `json`
  parses it, and a NaN amount silenced `amount > 50000` in the 0.2.0 reference verifier. Not
  representable in `vectors.json`, so `check.py` builds these two cases in memory.

### Vectors

24 cases (was 21): `action_param_wrong_type`, `omitted_fact_exists_undecided`,
`nested_param_wrong_type_undecided`. The 21 earlier cases are byte-identical; the 0.2.0 reference
verifier fails all three new ones (it authorizes the second and third). The reference verifier and
the hosted platform's TypeScript verifier return identical results on all 24 vectors and on 571
mutants derived from them (105 single-statement omissions, 466 retyped action parameters, nested
parameter fields and relying-party facts; 390 reach the fact checks or later, 147 reach rule
evaluation).

---

## [Repository] — 2026-10-06 (Documentation brought up to SPEC-008)

Documentation only. No normative text, schema or vector changes.

- README: SPEC-008 badge; the agent-acting-for-an-organisation framing; the Act as the fourth
  moment; a SPEC-007/008 section with the four gaps the Act closes; drafts listed in the contents
  and status tables; implementation status for SPEC-007 and SPEC-008 (reference and hosted
  verifiers pass all 14 and 21 vectors); second-party implementations invited.
- SECURITY.md: every spec listed as supported; revocation, chain-of-trust and act-binding
  bypasses in scope; Ed25519 named as the default seal key.
- DEPRECATION.md: status table covers SPEC-001 through 008.
- CONTRIBUTING.md and issue templates: a breaking change requires a new spec number (they still
  named SPEC-002, which has been the multi-agent extension since 2026-06-05); templates cover
  every spec, the drafts and both vector sets.
- chain-of-trust-vectors/README: fourteen cases, not eleven; the three undocumented cases
  (`key_revoked_intermediate`, both freshness-staple cases) added to the table.
- prototype/chain-of-trust/README: states that it implements the 1.7.0 root-first walk and where
  rev 1.8.0 target-first resolution is implemented.
- NOMOS-SPEC-008 §abstract, §10: implementation status updated to two author implementations.

---

## [NOMOS-SPEC-008 0.2.0, Draft] — 2026-10-05 (Withheld facts: three-valued evaluation)

### Why

Porting the SPEC-008 reference verifier found that 0.1.0 closed "the presenter supplies a false
fact" but not "the presenter leaves a fact out". The reference evaluator read a missing fact as
false, so an Act that omitted the bureau's bankruptcy statement was still AUTHORIZED by the allow
rule — and an Act that omitted the DTI statement on a $250,000 loan could be escalated and then
AUTHORIZED by two consents, although the rule that denies high-DTI loans outranks the escalation.

### Changed (normative)

- §6.2 (new): conditions evaluate to TRUE, FALSE or UNDECIDED (an absent or null fact makes any
  primitive that reads it UNDECIDED; Kleene logic for and/or/not; `exists` is always decided).
  An `allow` or `escalate` outcome commits only when no `block` or `escalate` decision that
  outranks it is UNDECIDED; otherwise the verdict is `INCOMPLETE` with `open_rules` and
  `open_facts`, and consents are not counted.
- §6 tables, §7, §11.6, §12 updated to match; abstract names the fourth gap.

### Vectors

21 cases (was 19): `omitted_fact_withholds_authorization`, `omitted_fact_cannot_be_consented_away`.
The bureau now testifies `delinquency_severity: "none"` explicitly in the cases that previously
relied on silence. `act-vectors/pub_lending_v1.nomos`, the generator's input, is committed
(reconstructed from the 0.1.0 vectors; regenerating from it reproduced them byte for byte).

---

## [Repository] — 2026-09-14 (Disclosed gap: `budget` constraints and cumulative enforcement)

Implementation/conformance disclosure only. No spec text or schema changes: §3.7's text and
`schema/artifact.schema.json` already describe the `budget` constraint type correctly as
written; the gap is between that text and what a caller might reasonably assume it guarantees
for a *cumulative* budget specifically.

### Why

While building a vertical slice for R-12 (conserved-state constraints — a running total checked
across calls, not a per-request threshold; design note:
`docs/design-notes/conserved-state-authority.md` in the AI_Navigator reference implementation,
public mirror at computableauthority.com/research/conserved-state-authority), traced how a
cumulative budget would actually be declared under the existing §3.7 `governance.constraints`
shape and found the spec's own `budget` type doesn't distinguish the case it can enforce from
the case it can't.

### Known gap (non-normative — no spec text changes)

§3.7 states: *"Constraints MUST be enforced on every execution."* For a constraint whose `rule`
expression is evaluable entirely from the facts supplied with a single request (e.g.
`amount <= 5000`), that guarantee holds — the reference evaluator has everything it needs at
evaluation time. It does **not** hold for a constraint whose `rule` references a *cumulative*
quantity (e.g. `annual_spend <= 20000`), because `annual_spend` is not something `can()` — or
any conformant, stateless evaluator — can independently verify. It arrives as an ordinary
caller-supplied fact, the same as any other input, and a caller can supply a false one.

§3.7 declares one `budget` type for both cases and states one enforcement guarantee for both,
with no field distinguishing "checkable from this call's own facts" from "checkable only
against external, caller-reported state." An artifact author writing `type: "budget"` in good
faith may reasonably read §3.7's "MUST be enforced" as covering the cumulative case too — it
does not, and nothing in the current text says so.

This is the same shape of disclosed-but-unfixed gap as the `conflict_policy`/`tie_breaker`
entry below (2026-08-18): a declaration whose enforcement the spec asserts more strongly than
any conformant stateless evaluator can actually deliver. Tracked here so it isn't rediscovered
as a surprise later, not fixed here — closing it properly means either (a) adding a field that
lets an artifact declare a constraint as cumulative, requiring a conformant runtime to source
that quantity from a stated external mechanism rather than an unauthenticated input fact, or
(b) explicitly scoping `budget` in §3.7 to the single-request case and naming the cumulative
case as a distinct, not-yet-specified concern. Neither is decided; R-12's design note names
several structural prerequisites (who scopes a cumulative ledger, who may draw against it, how
a stale claim against it is detected) that would need answers before either option could be
specified responsibly.

---

## [NOMOS-SPEC-007 v1.7.0 — Draft] — 2026-08-27

Every trust mechanism through NOMOS-SPEC-006 resolves a key by looking it up somewhere the
relying party already knows to ask. None of them let an **independent system with no prior
relationship to the issuer** recognize that issuer live, without a call home — the gap Paper 5's
R-08 finding names directly. This document specifies **chain-of-trust key certificates**: one
key certifying another, resolved entirely offline against a root the relying party has
independently pinned, the same delegation pattern a browser uses against its certificate store.
Also specifies key-level revocation (cascading correctly through every path to a revoked key, not
just the one that was checked) and how a successful chain resolution composes with rule
evaluation so a presented, never-registered artifact can answer "is this action permitted," not
only "is this artifact's issuer genuine."

Published as a **Draft**, deliberately: this document has exactly one implementation — the
reference one — and makes no interoperability claim until a second, independent implementation
exists. That is what publishing a Draft is for.

### Added (NOMOS-SPEC-007)

- **Key certificate** (§3) — detached, Ed25519-signed, JCS-canonicalized statement that a parent
  key certifies a child key, until an expiry. Deliberate sibling of NOMOS-SPEC-004's attestation
  object (same cryptographic shape) rather than a variant of it — an attestation is advisory and
  never gates evaluation; a key certificate is exactly the mechanism that determines whether an
  issuer is recognized at all.
- **Chain verification** (§4) — the normative walk algorithm from a pinned root to an artifact's
  own signing key. Order-independence is a required invariant, not an implementation detail: the
  presented chain is a set, verified by content matching at each step, never by array position.
  Six distinguishable outcomes (ALLOWED, ISSUER_NOT_RECOGNIZED, KEY_REVOKED, OUT_OF_SCOPE,
  SEAL_INVALID, MALFORMED) that a conformant verifier MUST NOT collapse into one another.
- **Key revocation** (§5) — a key's own parent withdraws its standing to sign, checked by kid at
  every hop of the walk so a revoked intermediate is dead on every path a presenter might
  construct through it, not just the one that happened to be checked.
- **Verification envelope** (§6) — `POST /verify` request/response shape with explicit wire
  version negotiation (`version: "1"`), rejecting an unrecognized envelope rather than guessing.
- **Chain verification composed with rule evaluation** (§7) — supplying `facts` alongside a
  presentation upgrades a bare `ALLOWED` into a real `AUTHORIZED`/`DENIED`/`ESCALATED` verdict,
  but only once the chain independently resolves — rule evaluation MUST NOT run, and MUST NOT be
  used to answer, when the issuer itself was never established.
- **§9 (non-normative)** explicitly scopes out root governance (who should operate a shared
  trust root) as a separate, unresolved question this document does not answer.

### Added — §3.4 delegation scope, enforced (2026-08-27, same Draft)

`scope` was specified as carried-and-signed but explicitly unenforced: a certificate reading
`scope: "industry:financial/lending"` placed no limit on what the certified key could sign. That
made "under what conditions" the one dimension of a delegation that was decorative — "for how
long" (expiry) and "to whom" (the chain) were both real. §3.4 now defines and requires
enforcement:

- **Grammar** — space-separated `dimension:value` terms, all of which must hold; absent means
  unrestricted, so every certificate issued before this keeps its exact prior meaning.
- **Two dimensions only** — `artifact` (exact match) and `industry` (hierarchical, on segment
  boundaries). `jurisdiction` is deliberately excluded; see the gaps below.
- **Fails closed twice** — a constrained dimension the artifact doesn't declare, or one the
  verifier doesn't recognize, puts the artifact out of scope. The second is X.509's critical-
  extension rule: silently skipping an unknown constraint would make every future dimension
  unenforceable against today's verifiers.
- **Monotonic narrowing** — effective scope accumulates along the chain (union of terms =
  intersection of the artifact sets they denote), so a later certificate cannot shed an earlier
  constraint by omitting it. A certificate that widens its own grant fails the path with
  `OUT_OF_SCOPE` rather than being silently intersected.
- **`OUT_OF_SCOPE`** — a new, distinct outcome (§4.4). A recognized issuer that wasn't delegated
  this artifact is NOT `ISSUER_NOT_RECOGNIZED`; only a broader delegation fixes the former and
  nothing the presenter does fixes the latter.

Four interop vectors cover it, including the widening case. Reference implementation:
`prototype/chain-of-trust/scope.ts`.

### Added — jurisdiction scope, certificate revocation, `reason_code` (2026-08-27, same Draft)

Three items previously listed as disclosed gaps. Two were work deferred rather than genuine
limitations, and saying "disclosed" did not make them any less missing:

- **`jurisdiction` scope now enforced.** Not by matching the free-prose `meta.jurisdictions`,
  which was the reason it was excluded — it reads a new `meta.jurisdiction_codes` list of ISO
  3166 codes and refuses anything that isn't a well-formed code. `US` contains `US-CA`. EVERY
  declared jurisdiction must be in scope; requiring only an overlap would let an artifact launder
  any jurisdiction by also declaring one in-scope code. The prose field stays where it belongs,
  in front of humans.
- **Certificate-level revocation** (§5.4) — withdraw ONE delegation while the key remains valid
  under any other certificate it holds. Certificates are identified by fingerprint (SHA-256 over
  the signed payload), content-derived so any verifier can check offline, and covering the payload
  rather than the signature so re-signing the same delegation does not evade a revocation of it.
  New outcome `CERTIFICATE_REVOKED`, which MUST NOT be reported as `KEY_REVOKED` — another
  certificate can resolve the former, nothing resolves the latter.
- **`reason` no longer overloaded.** Chain failures now carry `reason_code` (a fixed set of
  machine-readable codes); `reason` is only ever a human-readable sentence from rule evaluation.
  A wire change, made while this document is a Draft with no external implementations, precisely
  so it does not have to be lived with later.

### Known gaps (disclosed, §8.2)

- Exactly one implementation exists; no interoperability claim is made.
- Scope binds what an artifact DECLARES, not what it governs — a property of the mechanism
  (X.509 name constraints work the same way), stated so no reader assumes scope audits content.
- Adopting jurisdiction scope obliges every artifact under that delegation to declare
  `meta.jurisdiction_codes`; prose-only artifacts fail closed. That is the intended trade.

### Added — §5.5 freshness staples; walk-time revocation checks moved into the pure prototype (2026-08-28, same Draft)

§5's revocation checks assumed a verifier holds an authoritative source — a live lookup, or a
fetched copy of the §5.3 list. That assumption fails for exactly the relying party this document
exists for: an independent system verifying a chain entirely offline, with no revocation source
of its own. Left unaddressed, the primitive worked right up until the one property such a
verifier most needs from it.

- **Freshness staple** (§5.5) — a short-lived, Ed25519-signed "this key is not revoked as of T"
  proof, signed by the SAME key that could revoke it (never a platform-wide key — a deliberate
  rejection of the alternative that would recreate the "everyone depends on our server"
  dependency chain verification exists to remove). A presenter attaches staples to a
  presentation; a verifier with no revocation source of its own MAY use a valid one to raise a
  kid's confidence from `unchecked` to `staple`. The root is explicitly out of scope — nothing
  certifies a root, so nothing but the relying party's own decision to un-pin it answers "is my
  root still good."
- **`revocation_checked: "live" | "staple" | "unchecked"`** — new response field (§6.2), REQUIRED
  on `ALLOWED` and, per §7 composition, REQUIRED on `AUTHORIZED`/`DENIED`/`ESCALATED` too — a real
  permission decision MUST NOT silently drop the confidence disclosure the chain-authenticity
  result it's computed from already carries. Always the WEAKEST result among every kid on the
  resolved path, never the best; a caller MUST NOT see `unchecked` reported as if it were `live`
  or `staple`. Staples cover key revocation (§5.1-5.2) only — a revoked certificate (§5.4) is
  never staple-coverable, stated as scope rather than left to be assumed.
- **Key revocation (§5.1-5.2) and certificate revocation (§5.4) walk-time checks are now in the
  pure reference implementation**, not production-only. `chain-verify-core.ts` accepts caller-
  supplied `revokedKids` / `revokedCerts` sets and rejects a chain resolving through either, at
  every hop — the split in §8.3 is now stated precisely: checking a caller-supplied set needs no
  key custody, so it's here; producing or signing the §5.1/§5.3 statement/list objects themselves
  still does, so that stays production-only.
- **Two latent bugs fixed while extending this code, found by adding a real typecheck pass this
  reference implementation previously had no gate for**: `chain-verify-core.ts`'s internal
  `WalkResult` type named a field `reason` while every construction site and its one consumer
  used `reason_code` (`tsc` was never run against this file; `tsx` doesn't care); and
  `verify-chain.ts`'s CLI exit-code map was missing `CERTIFICATE_REVOKED` and `OUT_OF_SCOPE`
  entirely, so either verdict fell through to a printed `MALFORMED` and an exit code of 0 — a
  failed verification reported and exited as success. Both fixed; the exit-code map is now a
  `switch` so TypeScript enforces exhaustiveness on every future decision added.
- **§4.4 heading** no longer states a count of outcomes — it had already gone stale twice as
  outcomes were added since first published.
- **§5 renumbered into document order** — §5.3 (the revocation list) and §5.4 (certificate
  revocation) had drifted out of numeric order when certificate revocation was inserted between
  them in the previous entry; reordered without renumbering, so every existing `§5.4` cross-
  reference in this document, the reference implementation, and the schemas stays correct.
- Cross-implementation payload check (not a §8.2 interoperability claim — same author, two
  implementations): production's `server/lib/nomos-chain.ts` and this prototype's `key-cert.ts`
  produce byte-identical signed payloads for both a key certificate and a freshness staple.
- Reference implementation: 25/25 (`prototype/chain-of-trust/test.ts`, up from 17); interop
  vectors: 14/14 (`chain-of-trust-vectors/`, up from 7), adding a revoked-key case and two
  staple-coverage cases (full and partial hop coverage, pinning the weakest-link rule). New
  schema `schema/freshness-staple.schema.json`.

---

## [NOMOS-SPEC-006 v1.6.0] — 2026-08-25

A seal proves an artifact was produced by its issuer and hasn't changed since — it says nothing
about whether the issuer still stands behind it today. This document specifies **artifact
revocation**: a detached, issuer-signed statement that a specific sealed version should no
longer be relied upon, a signed and dated aggregation of statements for offline bulk-checking
(the CRL-equivalent, published at `/.well-known/nomos-revocations`), normative verifier
behavior — including honest, unmissable reporting when no revocation source is reachable
(fail-open, never silent) — and a `max_age` cache-freshness hint distinct from NOMOS-SPEC-003's
triangulation-drift staleness signal. Revocation is issuer-key-only in this version, mirroring
NOMOS-SPEC-004 §2.5's attester-revokes-its-own-attestation model; no new authority concept is
introduced. Reference implementation covers `max_age` on the public query path; the authenticated
execution path is a disclosed follow-on (§8.2 of the spec).

### Added (NOMOS-SPEC-006)

- **Revocation statement** (§3) — standalone signed object, never embedded in or mutating the
  artifact it revokes. Bound to an exact `artifact_hash` (replay protection, mirrors
  NOMOS-SPEC-004 §2.4). Uses `issued_at` rather than reusing NOMOS-SPEC-004's `revoked_at`, since
  that field means the opposite thing there (unsigned annotation vs. signed content) — same name
  across sibling specs would be a predictable implementation bug.
- **Revocation list** (§4) — signed, dated aggregation at `/.well-known/nomos-revocations`. Signs
  the list as a whole (`generated_at` + `statements`) in addition to each statement's own
  independently-verifiable signature.
- **Verifier behavior** (§5) — normative fail-open-but-loud handling when no revocation source is
  available offline; REVOKED reported as a result distinct from a tamper/forgery failure.
- **`max_age`** (§6) — advisory cache-freshness hint on query/execution responses, answering "how
  long may a caller hold this verdict before re-checking revocation," which the existing
  `staleness_advisory` (triangulation drift) does not address.
- **§7 (non-normative)** draws an explicit line between this and two unrelated things that share
  the word "deprecation" in this protocol family — spec-version deprecation (`DEPRECATION.md`)
  and Registry-implementation version lifecycle — neither of which implies revocation.
- **`schema/revocation-statement.schema.json`**, **`schema/revocation-list.schema.json`** (new).
- **`schema/public-query-response.schema.json`**, **`schema/execution-response.schema.json`** —
  added optional `max_age`.
- **`verify/verify.ts`** — new `--revocations <file>` flag implementing §5.1/§5.2 end-to-end:
  verifies the list signature, checks each statement independently regardless of list-level
  trust (a corrupted list transport must not hide a genuine revocation), and prints the required
  unmissable notice when no revocations file is supplied.

---

## [Repository] — 2026-08-19 (Reference evaluator conformance correction: `action` outcomes are not `escalate` outcomes)

Implementation/conformance correction only. No spec text changes: §4.3 already defines `action`
("Invokes a named action from `execution.actions`") and `escalate` ("Routes to human review") as
distinct outcome types and is unchanged.

### Why

The reference evaluator's internal outcome classifier had a fallback: any `then` action that
wasn't recognized as a decision (`allow`/`block`), a classification (`set`), or one of
`escalate`/`manual_review`/`hold`/`route_to` was treated as `escalated` — the same category as a
genuine escalation. §4.3's `action` outcome (invoking a named handler from `execution.actions`,
e.g. a standing duty like "perform annual audits") fell into this fallback and was silently
treated as if it, too, routed to human review — including competing in the same
priority comparison that decides the final verdict.

Measured on a real sealed 41-rule artifact: a request satisfying every real prohibition (no
violations, no anomalies — a case that should resolve `allow`) came back `escalate`, matched to
a rule whose only content was `{"type":"action","action_name":"annual_audit"}` — a standing
administrative duty with a default priority that happened to tie once any other rule in the
artifact had matched. 26 of the artifact's 41 rules are unconditional (`always == true`); most
hit this fallback.

### Corrected semantics (as now implemented)

- `action` outcomes accumulate (0..N) exactly like `emit`/obligation outcomes already did —
  reported in full, never competing for the verdict slot governed by §4.2's priority ordering.
- Only `escalate` (and the pre-existing internal aliases `manual_review`/`hold`/`route_to`)
  transfer decision authority and may override a lower-priority `allow`/`block`.
- Some already-sealed artifacts encode a genuine escalation as `{"type":"action","action_name":
  "escalate"|"route_to"|"manual_review"|"hold"}` rather than `{"type":"escalate", ...}` as §4.3
  requires — 15 rules in the live 851-rule EU AI Act artifact do this. The evaluator now
  recognizes exactly those four reserved words in `action_name` as a tolerance for
  already-produced data, never as general-purpose `action_name` matching (which would
  reintroduce the defect above for ordinary business labels like `annual_audit`). This is a
  runtime accommodation for non-conformant input, not new spec-conformant behavior — producers
  should emit `type: "escalate"` directly, per §4.3, rather than relying on it.

### Correction to this entry

The paragraph originally here claimed the extraction pipeline was "not yet corrected" to emit
`type: "escalate"` directly and needed a follow-on fix. That was wrong, found and corrected
within the hour: `nomos-legacy-adapter.ts`'s `actionToOutcome` — the function `toSpec()` runs at
seal time — already maps `escalate`/`manual_review`/`route_to`/`hold` to `type: "escalate"`
correctly, and has since the same-day fix recorded below (2026-08-18, "single-winner evaluation
silently discarding independent standing obligations"). The 15 EU AI Act rules cited above are
stale: that artifact's `extractor_version` is `v9`, sealed well before the 2026-08-18 fix. A
fresh extraction of the same source text today would produce spec-conformant `type: "escalate"`
directly. Re-sealing the artifact — not a code change — is what would bring it current; the
evaluator-side tolerance above remains correct and worth keeping regardless, since re-sealing
every historical artifact isn't instantaneous.

---

## [Repository] — 2026-08-18 (Known gap closed: `logic.resolution` is now binding)

Implementation/conformance change only. No spec text changes; §3.6 and §4.3 were already
correct and are unchanged.

### Closed

The gap recorded twice below — that the reference evaluator validated an artifact's declared
`logic.resolution` at seal time and then ignored it at evaluation time — is now closed. The
evaluator behind the Exchange's public query surface reads the artifact's own
`conflict_policy` and `tie_breaker` and resolves conflicts accordingly.

Two invariants bound the change, both asserted in the conformance suite:

- **Priority strictly dominates `tie_breaker`.** A tie_breaker settles an exact priority tie
  and can never promote a lower-priority outcome over a higher-priority one. Without this
  guard, `deny_wins` would reintroduce the escalation-precedence defect corrected earlier the
  same day.
- **`conflict_policy` governs which verdict wins, never whether obligations accumulate.**
  §4.3 scopes it to "when more than one decision is eligible". Obligations, workflows and
  classifications surface in full under every policy; collapsing them was the original defect
  this work began from.

Where an artifact declares no `tie_breaker`, the reference evaluator falls back to
`escalate_wins` rather than §3.6's RECOMMENDED `deny_wins`. §3.6 makes the field REQUIRED, so
there is no spec-defined behaviour for its absence; faced with a free choice, an undeclared tie
between human review and automatic rejection resolves to human review. A declared value always
governs. Implementers who prefer the recommended default should declare it explicitly, which is
what §3.6 already requires.

### Note for artifact producers

Measured across both real sealed artifacts available: the EU AI Act artifact (851 rules) showed
no change in outcome, and its pinned production verdicts are unchanged. A 38-rule health-sector
artifact showed 287 of 600 sampled evaluations change — 266 of them genuine exact-priority ties
newly resolved by its own declared `deny_wins`, with no priority inversions.

That difference is a property of the artifacts, not the runtime, and is worth stating plainly:
when most rules in an artifact share one priority, `tie_breaker` stops being an edge-case
setting and becomes the artifact's dominant decision mechanism. Producers that emit a default
`resolution` block without a deliberate policy choice should treat both fields — and the
priority spread that determines how often they are consulted — as substantive governance
decisions requiring the issuing authority's sign-off, not as boilerplate.

---

## [Repository] — 2026-08-18 (Reference evaluator conformance correction)

Implementation/conformance correction only. No spec text changes: §3.6, §4.3 and
`schema/artifact.schema.json` were already correct and are unchanged.

### Why

Reviewing the same-day decision-resolution change recorded below, differential-tested the
reference evaluator against the real sealed 851-rule EU AI Act artifact rather than against
hand-written fixtures alone. That change had exempted `block` (deny) outcomes from the
escalation-priority comparison entirely, on the reasoning that a denial is already maximally
restrictive so no escalation could make it more so.

That reasoning was wrong. An escalation is not a weaker denial — it states *who holds
authority to decide*. A decision at priority 700 routing a case to human review genuinely
outranks a decision at priority 500 permitting an automatic rejection, and the artifact's own
declared priority ordering is the only thing entitled to settle that. Measured on the real
artifact, the exemption returned an automatic denial in 65 of 400 sampled evaluations (16%)
where the sealed policy's own priorities called for human review.

### Corrected semantics (as now implemented)

- Decision resolution is governed **uniformly by declared `priority`** across `allow`, `block`
  and `escalate` outcomes. No outcome type is exempt from the comparison.
- A **higher-priority escalation is never overridden by a lower-priority denial** (or
  permission). A denial stands only where it genuinely outranks every applicable escalation.
- At an exact priority tie, escalation resolves the verdict — ambiguity at equal authority
  defers to a human rather than to an automatic outcome.
- Unconditional (`always == true`) escalations are standing obligations, not case-specific
  triggers, and do not by themselves force a verdict. This exclusion is load-bearing: the EU
  AI Act artifact carries 90 such rules, which fire on every input.
- Ordering remains deterministic: priority first, then rule id — never input array position.

### Validation

Differential and property-based validation against the sealed EU AI Act artifact, now retained
as a permanent regression suite rather than a one-off check. Across generated inputs it asserts
the evaluator never returns an automatic verdict while a conditional escalation of greater or
equal priority applies, never cites a lower-priority rule than the highest one that fired, and
produces identical results under shuffling of the rule array. Confirmed the suite genuinely
fails when the defect is reintroduced. Post-correction: zero human-review overrides, zero
cited-rule downgrades; all remaining differences versus the prior evaluator resolve toward
escalation and are justified by the artifact's own priority ordering.

The hand-written conformance matrix passed in full while this defect was live — it asserted
the incorrect behaviour directly. Validation against a real sealed artifact is what caught it.

---

## [Repository] — 2026-08-18 (Known gap: reference implementation)

> **Superseded by the two entries above (same day).** Escalation precedence was corrected to
> compare against `block` outcomes as well as `allow`, uniformly by declared priority; and the
> `conflict_policy` / `tie_breaker` gap recorded here is now **closed** — the reference
> evaluator reads and honours the artifact's declared `logic.resolution`. Retained as the
> record of how the gap was found and disclosed.

### Why

While fixing a confirmed defect in the reference implementation's decision resolution (a
single-winner evaluation loop was silently discarding independent standing obligations on a
real sealed artifact — 24 of 38 rules never evaluated), traced the fix against §3.6/§4.3's
`logic.resolution` contract and found the reference implementation doesn't actually implement
it.

### Known gap (non-normative — no spec text changes)

`server/lib/rule-evaluator.ts` — the reference implementation §4.1 already names for the
expression language, and the evaluator behind the Exchange's public query surface — does not
read `logic.resolution.conflict_policy` or `tie_breaker` from a sealed artifact. It now
implements a fixed internal model instead: `allow`/`block`-type outcomes compete for the
verdict (highest priority wins, ties broken deterministically by rule id — never array
position), while `set`/`emit`/`escalate`/`action`-type outcomes all accumulate independently,
with an accumulated escalation able to override a weaker `allow` when its priority is `>=` the
deciding rule's. This is closer in spirit to §3.6's RECOMMENDED default
(`collect_and_resolve` + `deny_wins`) than the single-winner behavior it replaced, but a
sealed artifact that explicitly declares a different `conflict_policy` (e.g. `first_match`)
currently has that declaration validated by schema and then silently ignored at evaluation
time.

Tracked as a known conformance gap, not fixed here — recorded so it doesn't get rediscovered
as a surprise later. `schema/artifact.schema.json` and §3.6's text are unchanged; both remain
correct as written.

---

## [NOMOS-SPEC-001 v2.1.0] — 2026-07-27 (Further correction to §4.1)

### Why

Asked to re-verify the v2.0.0 correction rather than trust it. Re-ran the corrected parser
against all 701 decisions of the same live EU AI Act artifact used to verify v2.0.0, instead
of the 8 hand-written examples checked the first time. Two decisions failed to parse:
`training_compute_flops > 1e+25` (scientific notation) and `annex_iii_point between "2,8"`
(the `between` operator, entirely undocumented). Reading `server/lib/rule-evaluator.ts`'s
actual tokenizer directly (not inferring from `docs/goals.md`'s aspirational design, which is
what v2.0.0's §4.1 was still built on) turned up three more real gaps: `in`/`contains` never
accepted an array literal — `[...]` is not valid syntax in this language, full stop; the only
two real functions are `exists()` and `matches()` (regex) — `len`, `lower`, and `startsWith`,
all confidently documented in v2.0.0, are not implemented anywhere; and there is no arithmetic
(`+`/`-`/`*`/`/` as binary operators do not exist — only as a number's sign or a scientific
notation exponent).

### Changed (breaking)

- **§4.1** rewritten against the real tokenizer: added `between "low,high"` (inclusive range)
  and scientific-notation numbers; changed `in`/`contains`/`between` to take a single
  comma-joined quoted string, never `[...]`; removed arithmetic entirely; restricted functions
  to `exists(field)` and `matches(field, "regex")`, removing `len`/`lower`/`startsWith`.
- `cli/nomos.ts` and `conformance/run.ts`'s Nomos-Expr v1 tokenizer/parser (kept in sync)
  updated identically.
- All 8 `examples/*.nomos`: every `field in ["a", "b"]` converted to `field in "a,b"` and
  re-sealed (the content, and therefore the hash, changed).

### Verification

Re-ran the exact check that caught this — all 701 decisions of the live EU AI Act artifact
now parse with zero errors (previously 2 failures), including live evaluation checks of
`between` and scientific-notation comparisons against real inputs, not just successful
parsing. Schema validation, `verify.py`/`verify.ts`/`cli/nomos.ts`, and the conformance suite
(23/23) all re-confirmed passing after the change.

---

## [NOMOS-SPEC-002 v1.2.0] — 2026-07-27 (Correction)

### Why

NOMOS-SPEC-001 v2.0.0 (below) removed the `spec_version` field, which §3 of
NOMOS-SPEC-002 v1.1.0 depended on: it required producers to set
`spec_version: "NOMOS-SPEC-002"` when `agents` was present, and required a
NOMOS-SPEC-001-only runtime to detect that value and refuse with
`spec_version_unsupported`. With `spec_version` gone, that detection mechanism
had nothing left to hook into. Flagged as an explicit, unresolved gap in the
NOMOS-SPEC-001 v2.0.0 release; resolved here now that the fix is a NOMOS-SPEC-002
decision to make, not a NOMOS-SPEC-001 one.

### Changed

- **§3 Artifact Extension** — detection moved from a `spec_version` value to
  the structural presence of a non-empty `agents` field. `agents` absent or
  `{}` → any conformant runtime may execute directly (unchanged permissive
  default). `agents` present and non-empty → a runtime without the
  NOMOS-SPEC-002 guard MUST refuse and return `agents_manifest_unsupported`
  (replacing `spec_version_unsupported`) rather than execute and silently drop
  every constraint the artifact declares. The safety property this section
  exists for — a runtime can't silently ignore a real `agents` manifest — is
  unchanged; only the mechanism moved from a version string neither side still
  emits to a field a runtime already has to inspect to know whether to run the
  guard at all.
- Updated `Extends: NOMOS-SPEC-001 v1.1.0` → `v2.0.0` in the header.

---

## [NOMOS-SPEC-001 v2.0.0] — 2026-07-27 (Breaking correction)

### Why

An EU AI Act artifact sealed and published on the reference deployment (nomosprotocol.com)
failed validation against this repo's own `schema/artifact.schema.json`. Investigation found
that §3 (Artifact Structure) and §4 (Rule Expression Language) of v1.1.0 described a structure
— top-level `artifact_id`/`version`/`rules`/`domain`/`confidence`/`readiness`/
`contradiction_report`, and a condition-tree object (`{op, field, value, left, right}`) — that
no conformant producer had ever actually emitted. It was written independently of the fielded
implementation and never reconciled against it. This release replaces §3/§4 with the structure
real sealed artifacts actually have, verified directly against the live artifact that failed.
Per `DEPRECATION.md` principle 2, this increments the spec version rather than being published
as editorial errata, because it changes what a conformant producer or runtime must accept.

### Changed (breaking)

- **§3 Artifact Structure** — top-level keys are now `nomos_version, meta, scope, data_contract,
  logic, governance, execution, audit, seal` (plus optional `agents`, `provenance`,
  `attestations`). The v1.1.0 shape (`artifact_id, version, spec_version, confidence, domain,
  rules, contradiction_report, readiness, seal`) is no longer the schema this repo validates
  against.
- **§4 Rule Expression Language** — a decision's `when` is a Nomos-Expr v1 **string**
  (`"invoice_amount > 25000"`), not a condition-tree object. Outcomes are a `then`/`else` array
  of typed objects (`allow | block | escalate | set | emit | action`), not a single
  `action: "ALLOW"|"DENY"|"ESCALATE"` field. §4.5 documents the old tree format as a deprecated,
  internal-only representation — conformant producers MUST NOT emit it.
- `schema/artifact.schema.json`, `schema/rule.schema.json` — rewritten to match.
- All 8 `examples/*.nomos` — rewritten to the new structure and properly re-sealed
  (HMAC-SHA256, the same published test key documented in the README: `deadbeef…`).
- `verify.py`, `verify.ts`, `cli/nomos.ts` — updated wherever they read the artifact's own
  structure (`meta.artifact_id`/`meta.version` instead of top-level; hash computation now
  additionally excludes `attestations`, not just `seal`, per §8.2 — a real, separate bug found
  during this pass, since an artifact with any attestation would previously fail integrity
  verification for a reason unrelated to tampering). `cli/nomos.ts`'s `exec` command now
  includes a real Nomos-Expr v1 tokenizer/evaluator in place of the old condition-tree walker.
  `verify.py`'s HMAC check now falls back from `seal.sig` to `seal.signature` — it previously
  only checked the legacy `sig` field name, unlike `verify.ts`/`cli/nomos.ts`, so it silently
  failed to verify any seal using the newer field name.
- `conformance/` — all 12 test vectors and 6 fixtures converted to the corrected structure;
  `run.ts`'s in-process evaluator rewritten around the real Nomos-Expr v1 parser instead of
  the condition-tree walker; `schema/execution-response.schema.json` corrected (`verdict:
  "proceed"/"escalate"/"deny"` was never real — the real `/api/v1/verify` response uses
  `outcome: "auto_approved"/"auto_rejected"/"escalated"`, and `contradictions` is always an
  empty array in the current implementation, not a live count). Added a new fixture,
  `sealed_no_signature.nomos`, and test `P2-neg`, asserting that `status: "sealed"` with
  `signature: null` is detectable as non-conformant — the exact defect this spec version
  exists to correct, now directly covered by the conformance suite itself.

### Corrected (non-breaking, real-vs-documented gaps found during this pass)

- **§6** — the `ExecutionReceipt` response documented in v1.1.0 is real and matches
  `POST /api/nomos/execute` (Domain execution) almost field-for-field; it was NOT rewritten.
  What was corrected: the endpoint citation in §6.1 (v1.1.0 attributed this receipt to
  `/api/v1/verify-decision`, which is a separate, real endpoint with its own different response
  shape — both are now documented, distinctly, in §6.1/§6.2). §6.9 (idempotency) previously
  asserted `correlation_id`-based response caching that does not exist in either
  implementation — now disclosed as a known gap rather than documented as working behavior.
- **§5** — `DECLARED/VALIDATED/CERTIFIED/PROVEN/SOVEREIGN` and `compiled/proven/sovereign` are
  two separate, real, non-interchangeable vocabularies (public demo artifacts vs. sealed
  Studio/Exchange artifacts respectively) that v1.1.0 conflated into one five-tier ARI-gated
  system. Both are now documented as what they actually are.
- **§7** — the audit-trail hash formula is now `SHA-256(previousHash + "|" + JCS(eventData) +
  "|" + timestamp)`, matching `server/lib/decision-audit.ts` in the reference deployment;
  v1.1.0's formula (`SHA-256(entry_id || artifact_id || ts || verdict || prev_hash)`) did not
  match any real implementation.
- **§11** — the reference deployment's two execution APIs use two different, real error-code
  vocabularies (one has no machine-readable `code` field at all). v1.1.0's unified error catalog
  didn't match either; both are now documented separately, honestly, as inconsistent.
- **§12.3** — `pub_lending_v1` is `DECLARED` tier in the real public-artifact registry, not
  `PROVEN` as v1.1.0's table claimed. The full, real five-artifact list is now given.

---

## [NOMOS-SPEC-001 §3.0] — 2026-07-27 (Clarification)

### Added

- **File extension and media type (§3.0)** — a `.nomos` artifact SHOULD use the `.nomos`
  extension and media type `application/vnd.nomos+json`, not a bare `.json` file with generic
  `Content-Type: application/json`. No change to artifact structure or sealing — this
  clarifies delivery/storage convention only, prompted by a hosted implementation that was
  serving sealed artifacts as `artifact.nomos.json` with `application/json`.

---

## [NOMOS-SPEC-005 v1.5.0] — 2026-07-22 (Draft)

A new, wholly optional capability area: querying **public** artifacts without
authentication. Nothing in NOMOS-SPEC-001–004 changes; a runtime implementing
only the authenticated model in NOMOS-SPEC-001 §6 is unaffected.

### Added (NOMOS-SPEC-005)

- **Public query (§1, MUST)** — `POST /query`-shaped request/response for
  asking a public artifact whether an action is allowed. No API key, no
  `domain_id`. Verdict vocabulary `AUTHORIZED | DENIED | ESCALATED`.
- **Transcript retrieval (§2, MUST)** — `GET /queries/{query_id}`, unchanged,
  any time. `audit_hash` independently re-computable from `{ query_id,
  seal_hash, inputs, verdict, queried_at }` without calling the runtime.
- **Completeness disclosure (`open_higher_priority_count`, §1.4)** — how many
  higher-priority rule conditions were still unresolved at the exact moment a
  verdict was sealed. Lets two structurally different situations — every fact
  known vs. proceeding with facts still missing — stay distinguishable on a
  permanent transcript instead of looking identical. Excluded from
  `audit_hash` (it discloses completeness, it isn't itself an attested fact).
- **Guided interaction (§3, RECOMMENDED)** — a stateless endpoint compiling an
  artifact's own rules into progressive `situation` / `checklist` /
  `conditional_verdict` screens, so a caller doesn't need to already know every
  field name. Labels/definitions MUST be derived deterministically from the
  artifact's own contents — normatively, not from a language model at request
  time. §3.4 prohibits asserting a bundle of facts from one caller choice
  unless each fact is independently confirmable.
- **Decision atlas (§4, OPTIONAL)** — the artifact's full rule set as browsable
  data, grouped by verdict.
- **`schema/public-query-request.schema.json`**, **`schema/public-query-response.schema.json`** — new, additive schemas.

---

## [NOMOS-SPEC-004 v1.4.0] — 2026-07-13

Two optional, backward-compatible capabilities: composable artifacts and third-party attestations. Neither changes how a sealed artifact evaluates — composition is a pre-seal transform, attestation is a post-seal annotation.

### Added (NOMOS-SPEC-004)

- **Composable artifacts (`extends`)** — a base artifact owns shared rules; a child declares an overlay (override / add / remove) and is composed at BUILD time into a single self-contained sealed artifact. §1.2 pins the deterministic merge algorithm (walk base in order; override in place; drop `removed`; append locals; merge variables). A `composition` provenance block (inherited / overridden / removed / local, `extends.seal_hash`) is written before sealing, so it is covered by the seal. "Change once, everywhere" is realised by **re-composition** against a new base with the overlay re-applied. §1.5 requires contradiction detection over the merged set (cross-tree conflicts).
- **Third-party attestations (`attestations`)** — a detached signature by a party OTHER than the issuer (regulator / auditor / authority), made with the attester's OWN key over the artifact's seal hash. Binds to one version, travels with the file, verified with the attester's public key by `kid` at `/.well-known/nomos-signing-keys`. §2.4 mandates BOTH a signature check and a binding check (`artifact_hash == seal.hash`) to block replay. Revocable via `revoked_at`.
- **Seal-hash exclusion (normative)** — the seal now covers the artifact minus **both** `seal` and `attestations`, so an attestation can be appended or removed without invalidating the seal. Backward compatible: a v1.0 artifact has no `attestations`, so the computation is unchanged for all existing artifacts.
- **`schema/artifact.schema.json`** — added optional `composition` and `attestations`; `spec_version` enum extended to include `NOMOS-SPEC-003` and `NOMOS-SPEC-004`.

---

## [Repository] — 2026-07-13

Publicly verifiable seals: asymmetric signing so any party can verify a sealed `.nomos` offline with a public key — no shared secret and no call to the sealing authority. Backward compatible (existing HMAC seals still verify).

### Added / Changed (NOMOS-SPEC-001)

- **§8 Sealing** — **Ed25519 asymmetric signing is now RECOMMENDED.** The authority signs with a private key; anyone verifies with the published public key, which cannot forge a seal. HMAC-SHA256 reclassified as LEGACY (symmetric — not third-party verifiable). The signed message is `JCS({hash, signed_by})`; the seal gains `signature_algorithm`, `signed_by`, `signature` (base64), and `kid`.
- **§8.1 Verification** — restated as two independent, offline checks that both MUST pass: integrity (recompute JCS/SHA-256 hash) and authenticity (Ed25519 against the public key by `kid`, or HMAC with the secret). Clarified why both are required.
- **§8.2 Public key discovery** — `GET /.well-known/nomos-signing-keys` (a key **set**), and `kid = base64url(SHA-256(SPKI-DER(pubkey)))[:16]`.
- **§8.3 Key rotation** — asymmetric keys MAY rotate without invalidating old seals, provided retired public keys stay published; each seal names its signer via `kid`.
- **§9.2 Conformance** — a producer claiming "publicly verifiable" MUST use an asymmetric algorithm and publish its public key; HMAC MUST NOT be represented as publicly verifiable.
- **§10 Security** — private-key vs public-key protection; key-provenance guidance (TLS/DNS today, transparency log for a stronger anchor).
- **`schema/artifact.schema.json`** — the `seal` object is now a `oneOf` of the asymmetric (recommended) and legacy-HMAC forms.
- **Reference verifiers** — `verify/verify.ts` (zero-dep, Node-native Ed25519) and `verify/verify.py` (`cryptography` for Ed25519) upgraded to verify Ed25519 seals via `--url` (fetch published key) or `--pubkey` (offline). Both verify a production-sealed artifact against the published key and reject tampered artifacts.

---

## [NOMOS-SPEC-003 v1.3.1] — 2026-06-24

Closes three underspecification gaps identified in implementer review.

### Changed (NOMOS-SPEC-003 v1.3.1)

- **§6.1 Triangulation baseline** — promoted from two-field hint to a normative
  record schema with four required fields (`artifact_id`, `artifact_version`,
  `triangulated_at`, `decision_volume_at_triangulation`); keyed by
  `artifact_id + artifact_version`; immutability guarantee added ("MUST NOT be
  modified after it is written"); fork semantics defined (forked artifacts have
  no inherited baseline)
- **§6.2 Staleness delta** — "approximate counting is acceptable" clause added;
  exact global counter consistency is not required; implementations MUST NOT
  block responses to achieve it; delta is now keyed per `artifact_id + version`
- **§10.1 Clock integrity** — distributed / microservice skew mitigation pattern
  added: initiating service captures a single timestamp and propagates it via
  `execution_at`; policy runtime uses caller-supplied instant for all temporal
  checks, eliminating inter-service skew

---

## [NOMOS-SPEC-003 v1.3.0] — 2026-06-24

Deterministic replay — closes the regulatory audit requirement.

### Added (NOMOS-SPEC-003 v1.3.0)

- **§8 Deterministic replay** — `execution_at` optional field in the execution
  request; runtime uses that timestamp for all temporal bound checks; future
  timestamps rejected with `INVALID_EXECUTION_AT` (422); determinism guarantee:
  same artifact + same inputs + same `execution_at` → identical verdict always;
  replay executions marked `replay: true` in response and audit trail; SHOULD NOT
  increment staleness deltas or drift metrics
- **§9.1 Conformance** — updated to include deterministic replay as requirement 7;
  conformance levels updated: Full now requires §3–§8
- **§10.3 Security** — replay integrity considerations: future timestamp rejection,
  audit marking, determinism transparency
- **`schema/execution-response.schema.json`** — added `replay` boolean and
  `execution_at` string fields; added `expired_rules` string array

---

## [NOMOS-SPEC-003 v1.2.0] — 2026-06-24

Temporal validity and staleness signalling — Spec 3 foundations.

### Added (NOMOS-SPEC-003)

- **`spec/NOMOS-SPEC-003.md`** — new spec document: temporal bounds on rules + staleness signal
- **§3 Temporal validity** — `valid_from` and `valid_until` optional fields on Rule; half-open interval `[valid_from, valid_until)`; rules outside active window are skipped without error
- **§4 Runtime algorithm** — execution instant captured once per call; all temporal bounds evaluated against the same instant; expired rules do not contribute to verdict
- **§5 Audit trace extension** — `result: "expired"` added to the decision trace result union; every skipped rule produces a trace entry so the audit record reflects the complete rule set at decision time
- **§6 Staleness signal** — triangulation baseline (`triangulated_at`, `decision_volume_at_triangulation`) recorded at seal time; staleness delta computed after each execution; advisory emitted when delta ≥ threshold (default 500)
- **§7 Response extension** — `staleness_advisory` optional object in execution response: `triangulated_at`, `decisions_since_triangulation`, `threshold`, `recommendation`; never affects verdict

### Updated (schemas)

- **`schema/rule.schema.json`** — added `valid_from` and `valid_until` optional string (date-time) fields
- **`schema/execution-response.schema.json`** — added `staleness_advisory` optional object with required sub-fields

---

## [Repository] — 2026-06-11

World-class gap closure: error catalog, data contract formalization, conformance test vectors, artifact versioning semantics, idempotency guarantee, five new domain examples, and deprecation policy.

### Added (NOMOS-SPEC-001)

- **§3.2 Version lifecycle** — normative rules for when to increment MAJOR / MINOR / PATCH; in-flight execution behaviour; re-sealing requirements
- **§3.9 `data_contract`** — formal definition of the optional `data_contract` field (previously implemented in the runtime but absent from the spec); `required_fields` is the normative constraint; `field_types` is informational
- **§6.5 Idempotency** — `request_id` is the idempotency key; duplicate within dedup window returns `cached: true` without a new audit entry; `request_id` as primary key is now normative
- **§11 Error Catalog** — comprehensive table of all machine-readable error codes (`spec_version_unsupported`, `seal_verification_failed`, `artifact_not_found`, `data_contract_violation`, `confidence_tier_invalid`, `duplicate_request_id`, `chain_corruption`, `unsupported_operator`, `unknown_agent`, `deny_list_violation`); standard error response envelope (`code`, `message`, `hint`, `doc_url`, `request_id`)

### Added (schemas)

- **`schema/artifact.schema.json`** — `data_contract` optional object with `required_fields: string[]` and `field_types: object`

### Added (conformance)

- **`conformance/vectors/`** — 12 deterministic test vectors for SDK authors:
  - v01–v03: verdict correctness (`eq` allow, `gt` deny, no-match default)
  - v04–v06: conflict resolution (`first_match`, `collect_and_resolve`, `highest_priority`)
  - v07–v09: missing context / escalation (`data_contract_violation`, unknown operator, AND branch partial)
  - v10–v12: seal security (tampered payload, unknown spec_version, duplicate `request_id`)
- **`conformance/vectors/README.md`** — vector format spec and usage guide
- **`conformance/run.ts`** — extended to run vector suite; 22 total tests (10 structural + 12 vectors)

### Added (examples)

- **`examples/insurance_underwriting_v1.nomos`** — property insurance; `in`, `gte`, `collect_and_resolve`; 6 rules; includes `data_contract`
- **`examples/procurement_approval_v1.nomos`** — B2B procurement; monetary thresholds, multi-level escalation, `first_match`; 6 rules
- **`examples/content_moderation_v1.nomos`** — trust & safety; `in`, `nin`, `and`; repeat-violator escalation; 6 rules
- **`examples/access_control_v1.nomos`** — IAM / zero-trust; `in` for role arrays, `highest_priority`; nested AND conditions; 6 rules
- **`examples/credit_scoring_v1.nomos`** — consumer credit; `CERTIFIED` confidence; `data_contract`; intentional contradiction in `contradiction_report`; 6 rules

### Added (governance)

- **`DEPRECATION.md`** — formal deprecation policy: 3-year minimum support window, 12-month notice before End of Life, per-stakeholder guidance, artifact migration steps

---

## [NOMOS-SPEC-001] — 2026-01-15

Initial public release of the NOMOS Protocol specification.

### Added

- **§1–2** Conventions and terminology (RFC 2119 keywords, full glossary)
- **§3** Artifact structure: `artifact_id`, `version`, `spec_version`, `confidence`, `domain`, `rules`, `contradiction_report`, `readiness`, `seal`
- **§4** Rule Expression Language: condition AST with leaf nodes (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `nin`, `exists`, `regex`) and branch nodes (`and`, `or`, `not`); conflict resolution modes (`first_match`, `collect_and_resolve`, `highest_priority`)
- **§5** Confidence classification: `DECLARED` (policy-only) and `CERTIFIED` (triangulated against behavioral data)
- **§6** Execution model: request format, 6-step evaluation pipeline, verdict schema, missing context handling
- **§7** Audit trail: entry schema, SHA-256 hash chain, chain verification requirements
- **§8** Sealing procedure: JCS/RFC 8785 canonicalization → SHA-256 → HMAC-SHA256; verification steps; key rotation guidance
- **§9** Conformance requirements for runtimes and artifact producers
- **§10** Security considerations: seal key protection, replay attacks, context injection, audit trail integrity, confidence tier integrity
- `schema/artifact.schema.json` — JSON Schema (Draft 2020-12) for `.nomos` artifacts
- `schema/rule.schema.json` — JSON Schema for rule objects including recursive condition AST
- `examples/lending_policy_v1.nomos` — DECLARED example (public library lending policy, 5 rules)
- `examples/healthcare_triage_v1.nomos` — CERTIFIED example (emergency department triage, 5 rules)
- `examples/minimal_v1.nomos` — minimal DECLARED example (2 rules, for onboarding)
- `verify/verify.py` — reference verifier, Python stdlib only
- `verify/verify.ts` — reference verifier, Node.js built-in crypto only

---

## [NOMOS-SPEC-002] — 2026-06-05 (Active)

Multi-agent governance extension. Adds caller-identity verification to the
NOMOS execution model. NOMOS-SPEC-001 artifacts remain valid without
modification — the `agents` field is optional and defaults to permissive mode.

### Added

- **`agents` manifest** — top-level optional field mapping agent identifiers
  to `AgentDefinition` objects; included in seal hash
- **`AgentDefinition`** — `permissions` (allow list), `cannot_call` (deny
  list), `constraints` (Phase 5 evaluated), `audit_level` override, plus
  reserved fields `authority` and `output_contract` for future versions
- **Runtime guard** — six-phase algorithm executed before rule evaluation:
  manifest presence → agent registration → deny list → allow list →
  constraints → audit level
- **Phase 3 hard-block** — deny list violations block in both advisory and
  enforce mode; cannot be downgraded
- **Phase 5 constraints evaluation** — structured `SpecAgentConstraint[]`
  array evaluated against request payload before rule execution
- **Permissive mode** — artifacts with no agents manifest pass through the
  guard untouched; every call tagged `guard_mode: "permissive"` in audit trail
- **Advisory / enforce modes** — advisory (default) escalates violations
  without blocking; enforce mode terminates on any violation
- **Guard audit events** — `guard_permissive`, `guard_unknown_agent`,
  `guard_deny_list_hit`, `guard_permission_denied`, `guard_constraint_violated`,
  `guard_audit_insufficient`, `guard_pass`; emitted at all audit levels
  including `minimal`
- **Audit level semantics** — `minimal`, `standard`, `forensic` field sets
  defined; per-agent override of global logging level
- **Conformance checklist** — MUST/SHOULD requirements for SPEC-002 runtimes
- **`spec/NOMOS-SPEC-002.md`** — full specification document

### Changed — 2026-06-08

- **`constraints` field type** — changed from `Record<string, number|boolean|string>`
  (untyped key-value bag) to `SpecAgentConstraint[]` (structured array).
  **Breaking change for any implementation that used the old Record format.**
  Migration: replace `{ "require_risk_score_below": 0.6 }` with
  `[{ "field": "risk_score", "operator": "lt", "value": 0.6 }]`.
- **Phase 5 is now evaluated** — runtimes MUST evaluate `constraints` in
  Phase 5. Prior requirement to skip Phase 5 is removed.
- **New guard event** — `guard_constraint_violated` added for Phase 5 failures.
- **Status** — moved from Draft to Active.

### Reserved (defined, not evaluated in this version)

- `authority` — multi-agent authority override evaluation
- `output_contract` — downstream field validation before propagation

---
