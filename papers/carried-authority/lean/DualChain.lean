/-
  NOMOS-SPEC-007 rev. 1.12.0 dual keys (RFC-0002), following the reference resolver
  (@nomosprotocol/verify, chain.ts `validate`, `rootKeys`; suites.ts `verifySuite`).

  Core Lean 4, built on Chain.lean. Check with:  lake build DualChain

  A key is classical, or dual: a classical key with an ML-DSA half of level 65 or 87. Signatures
  are abstract: `vc` verifies a classical signature under the parent's key, `vq a q` an ML-DSA
  signature with suite `a` under ML-DSA key `q`, both over the certificate's payload (§3.2), which
  carries `child_pq_public_key_pem` (absent, null or a key) and excludes `pq_algorithm` and
  `pq_signature`. A dual hop is a Chain.lean hop on the certificate's classical half, plus:
  * `preCheck`, the dual block `validate` runs before any signature: under a classical parent,
    `pq_without_dual_parent` if any dual field is present, then `dual_required` below a dual root;
    under a dual parent, `dual_signature_required` if any dual field is absent, then `invalid_key`
    for a child ML-DSA key that is not ML-DSA-65/87. The checks `validate` runs earlier (child key,
    child kid, `suite` term) read no dual field, so these are the reasons the resolver reports;
  * under a dual parent, the ML-DSA signature verifies with suite `pq_algorithm`, which is ML-DSA-87;
  * the child's ML-DSA key is not revoked (§5: either half revokes).
  The next parent's ML-DSA half is the certificate's `child_pq_public_key_pem` (`?? null`). A
  pinned dual root's ML-DSA key is ML-DSA-87 and unrevoked (`rootKeys`, §4.1).

  Results:
  * `dual_acceptance_requires_both`: on an accepted path, every certificate whose parent is dual
    carries `child_pq_public_key_pem`, and both its classical signature and its ML-DSA-87
    signature verify over the payload that includes it.
  * `no_downgrade`: removing `pq_signature` from a certificate whose parent is dual fails the path
    with `dual_signature_required` (`no_downgrade_any_field`: removing any of the three dual
    fields). `pq_without_dual_parent`: a certificate by a classical parent that carries a dual
    field fails the path with that reason.
  * `dual_root_all_certifiers_dual87`: on a path accepted under a dual root, every key that
    certifies another (every parent, the root included) is dual with an ML-DSA-87 half. This uses
    one hypothesis about the suites: an ML-DSA signature with suite `a` verifies only under a key
    of level `a` (`verifySuite`'s `suite_key_mismatch`). The target may be classical (a witness or
    a passkey approver), as §3.9 allows.
  * `dual_refines_chain`: every accepted dual path is, on its classical half, a valid Chain.lean
    path, so Propositions 2–3 and `statement_authority_from_root` hold of every dual chain
    (`dual_resolves_chain`). `classical_root_conservative`: under a classical root, a path is
    accepted exactly when Chain.lean accepts it and no certificate on it carries a dual field.
    Nothing below a classical root is dual.
  * `pq_revocation_complete`: on an accepted path no child's ML-DSA half is revoked.
  * `Ex.dual_chain_resolves`: a dual root, a dual intermediate and a classical witness resolve, so
    the conditions above are satisfiable; `Ex.stripped_witness_refused`: without its
    `pq_signature` the witness's certificate fails.
-/

import Chain

set_option linter.unusedSectionVars false

namespace DualChain

open Chain

/-- The ML-DSA parameter sets NOMOS-SPEC-010 0.3.0 registers. -/
inductive Level | l65 | l87
  deriving DecidableEq

variable {Key Dim Val QK Sig : Type} [DecidableEq Key] [DecidableEq Dim]

structure DCert (Key Dim Val QK Sig : Type) where
  parent : Key
  child : Key
  scope : Scope Dim Val
  /-- `child_pq_public_key_pem`: `none` absent, `some none` null, `some (some q)` the child's ML-DSA key -/
  childPq : Option (Option QK)
  /-- `pq_algorithm`, when present -/
  pqAlg : Option Level
  /-- `pq_signature`, when present -/
  pqSig : Option Sig
  /-- `signature`, the classical half -/
  sig : Sig
  /-- inside its validity window -/
  inWindow : Bool
  fp : Nat

/-- §3.2: what both signatures cover. `child_pq_public_key_pem` is in it whenever the
    certificate carries it; `pq_algorithm` and `pq_signature` are not. -/
structure Payload (Key Dim Val QK : Type) where
  parent : Key
  child : Key
  scope : Scope Dim Val
  childPq : Option (Option QK)

def payload (c : DCert Key Dim Val QK Sig) : Payload Key Dim Val QK :=
  ⟨c.parent, c.child, c.scope, c.childPq⟩

structure DEnv (Key Dim Val QK Sig : Type) extends Env Key Dim Val where
  /-- the classical signature verifies under the parent's classical key -/
  vc : Key → Payload Key Dim Val QK → Sig → Bool
  /-- an ML-DSA signature with suite `a` verifies under ML-DSA key `q` -/
  vq : Level → QK → Payload Key Dim Val QK → Sig → Bool
  /-- an ML-DSA key's parameter set -/
  level : QK → Level
  /-- a canonical ML-DSA-65 or ML-DSA-87 key (`loadKey`) -/
  pqKeyOk : QK → Bool
  /-- revoked by its `pq_kid` -/
  revokedPq : QK → Prop

/-- The certificate's classical half, as Chain.lean sees it. -/
def toCert (env : DEnv Key Dim Val QK Sig) (c : DCert Key Dim Val QK Sig) : Cert Key Dim Val :=
  ⟨c.parent, c.child, c.scope, env.vc c.parent (payload c) c.sig && c.inWindow, c.fp⟩

/-- Any of the three dual fields is present. -/
def hasPq (c : DCert Key Dim Val QK Sig) : Bool := c.childPq.isSome || c.pqAlg.isSome || c.pqSig.isSome
/-- All three dual fields are present. -/
def allPq (c : DCert Key Dim Val QK Sig) : Bool := c.childPq.isSome && c.pqAlg.isSome && c.pqSig.isSome

/-- The child's ML-DSA half: the next parent's. -/
def nextPq (c : DCert Key Dim Val QK Sig) : Option QK :=
  match c.childPq with
  | some (some q) => some q
  | _ => none

inductive Reason | pq_without_dual_parent | dual_required | dual_signature_required | invalid_key
  deriving DecidableEq

/-- `validate`'s dual block, before the signature check (§3.3, §3.9), given whether the root is dual
    and the parent's ML-DSA half. -/
def preCheck (env : DEnv Key Dim Val QK Sig) (rootDual : Bool) (ppq : Option QK)
    (c : DCert Key Dim Val QK Sig) : Option Reason :=
  match ppq with
  | none =>
    if hasPq c then some .pq_without_dual_parent
    else if rootDual then some .dual_required
    else none
  | some _ =>
    if !allPq c then some .dual_signature_required
    else match c.childPq with
      | some (some q) => if env.pqKeyOk q then none else some .invalid_key
      | _ => none

/-- Under a dual parent with ML-DSA half `q`: the ML-DSA signature verifies with suite
    `pq_algorithm`, then `pq_algorithm` is ML-DSA-87 (`pq_level`). -/
def PqOk (env : DEnv Key Dim Val QK Sig) (q : QK) (c : DCert Key Dim Val QK Sig) : Prop :=
  ∃ a s, c.pqAlg = some a ∧ c.pqSig = some s ∧ env.vq a q (payload c) s = true ∧ a = .l87

/-- One dual hop: the dual block, the Chain.lean hop on the classical half, the ML-DSA signature
    under a dual parent, and revocation of the child's ML-DSA half. -/
def DHop (env : DEnv Key Dim Val QK Sig) (rootDual : Bool) (eff : Scope Dim Val) (pos : Nat)
    (ppq : Option QK) (c : DCert Key Dim Val QK Sig) : Prop :=
  preCheck env rootDual ppq c = none ∧ Hop env.toEnv eff pos (toCert env c) ∧
  (∀ q, ppq = some q → PqOk env q c) ∧ (∀ q, c.childPq = some (some q) → ¬ env.revokedPq q)

/-- A valid path from key `k` (ML-DSA half `kq`) with effective scope `eff`, to target `tgt`
    (ML-DSA half `tq`) with scope `out`. -/
def DValid (env : DEnv Key Dim Val QK Sig) (rd : Bool) :
    Nat → Key → Option QK → Scope Dim Val → List (DCert Key Dim Val QK Sig) → Key → Option QK → Scope Dim Val → Prop
  | _, k, kq, eff, [], tgt, tq, out => tgt = k ∧ tq = kq ∧ out = eff
  | pos, k, kq, eff, c :: cs, tgt, tq, out =>
    c.parent = k ∧ DHop env rd eff pos kq c ∧
    DValid env rd (pos + 1) c.child (nextPq c) (merge eff c.scope) cs tgt tq out

/-- `resolveKey` on one candidate: the pinned root (classical, or dual with an ML-DSA-87 half),
    neither half revoked, unrestricted. -/
def DResolves (env : DEnv Key Dim Val QK Sig) (root : Key) (rootPq : Option QK)
    (path : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK) (out : Scope Dim Val) : Prop :=
  (∀ q, rootPq = some q → env.level q = .l87) ∧ ¬ env.revokedKey root ∧
  (∀ q, rootPq = some q → ¬ env.revokedPq q) ∧
  DValid env rootPq.isSome 0 root rootPq (fun _ => none) path tgt tq out

/-- `P ppq c` holds of every certificate `c` on the path, `ppq` being its parent's ML-DSA half. -/
def EveryHop (P : Option QK → DCert Key Dim Val QK Sig → Prop) :
    Option QK → List (DCert Key Dim Val QK Sig) → Prop
  | _, [] => True
  | kq, c :: cs => P kq c ∧ EveryHop P (nextPq c) cs

/-! ## Path structure -/

theorem every_hop (env : DEnv Key Dim Val QK Sig) (rd : Bool) {P : Option QK → DCert Key Dim Val QK Sig → Prop}
    (h : ∀ eff pos kq c, DHop env rd eff pos kq c → P kq c) :
    ∀ (pos : Nat) (k : Key) (kq : Option QK) (eff : Scope Dim Val) (cs : List (DCert Key Dim Val QK Sig))
      (tgt : Key) (tq : Option QK) (out : Scope Dim Val),
      DValid env rd pos k kq eff cs tgt tq out → EveryHop P kq cs
  | _, _, _, _, [], _, _, _, _ => trivial
  | pos, _, kq, eff, c :: cs, tgt, tq, out, ⟨_, hop, hv⟩ =>
    ⟨h eff pos kq c hop, every_hop env rd h (pos + 1) _ _ _ cs tgt tq out hv⟩

theorem valid_append (env : DEnv Key Dim Val QK Sig) (rd : Bool) :
    ∀ (pre : List (DCert Key Dim Val QK Sig)) (pos : Nat) (k : Key) (kq : Option QK) (eff : Scope Dim Val)
      (rest : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK) (out : Scope Dim Val),
      DValid env rd pos k kq eff (pre ++ rest) tgt tq out →
      ∃ m mq e, DValid env rd pos k kq eff pre m mq e ∧ DValid env rd (pos + pre.length) m mq e rest tgt tq out
  | [], pos, k, kq, eff, rest, tgt, tq, out, h => ⟨k, kq, eff, ⟨rfl, rfl, rfl⟩, by simpa using h⟩
  | p :: pre, pos, k, kq, eff, rest, tgt, tq, out, ⟨hp, hop, hv⟩ => by
    obtain ⟨m, mq, e, h1, h2⟩ := valid_append env rd pre (pos + 1) _ _ _ rest tgt tq out hv
    refine ⟨m, mq, e, ⟨hp, hop, h1⟩, ?_⟩
    have : pos + 1 + pre.length = pos + (p :: pre).length := by simp only [List.length_cons]; omega
    rw [← this]; exact h2

theorem valid_det (env : DEnv Key Dim Val QK Sig) (rd : Bool) :
    ∀ (pre : List (DCert Key Dim Val QK Sig)) (pos : Nat) (k : Key) (kq : Option QK) (eff : Scope Dim Val)
      (m : Key) (mq : Option QK) (e : Scope Dim Val) (m' : Key) (mq' : Option QK) (e' : Scope Dim Val),
      DValid env rd pos k kq eff pre m mq e → DValid env rd pos k kq eff pre m' mq' e' → m = m' ∧ mq = mq' ∧ e = e'
  | [], _, _, _, _, _, _, _, _, _, _, ⟨h1, h2, h3⟩, ⟨h1', h2', h3'⟩ => by
    subst h1 h2 h3 h1' h2' h3'; exact ⟨rfl, rfl, rfl⟩
  | _ :: pre, pos, _, _, _, m, mq, e, m', mq', e', ⟨_, _, hv⟩, ⟨_, _, hv'⟩ =>
    valid_det env rd pre (pos + 1) _ _ _ m mq e m' mq' e' hv hv'

/-- A certificate the dual block refuses fails every path it is on, at the state its prefix reaches. -/
theorem rejected_at (env : DEnv Key Dim Val QK Sig) (rd : Bool) (pos : Nat) (k : Key) (kq : Option QK)
    (eff : Scope Dim Val) (pre : List (DCert Key Dim Val QK Sig)) (c : DCert Key Dim Val QK Sig)
    (post : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK) (out : Scope Dim Val)
    (m : Key) (ppq : Option QK) (e : Scope Dim Val) (r : Reason)
    (hpre : DValid env rd pos k kq eff pre m ppq e) (hr : preCheck env rd ppq c = some r) :
    ¬ DValid env rd pos k kq eff (pre ++ c :: post) tgt tq out := by
  intro h
  obtain ⟨m', mq', e', h1, h2⟩ := valid_append env rd pre pos k kq eff (c :: post) tgt tq out h
  obtain ⟨_, rfl, _⟩ := valid_det env rd pre pos k kq eff m ppq e m' mq' e' hpre h1
  obtain ⟨_, ⟨hpc, _⟩, _⟩ := h2
  rw [hr] at hpc; cases hpc

/-! ## 1. A dual parent's certificate is accepted only on both signatures -/

theorem allPq_of_pre (env : DEnv Key Dim Val QK Sig) (rd : Bool) (q : QK) (c : DCert Key Dim Val QK Sig)
    (h : preCheck env rd (some q) c = none) : allPq c = true := by
  cases ha : allPq c
  · simp [preCheck, ha] at h
  · rfl

/-- Under a dual parent with ML-DSA half `q`: the certificate carries `child_pq_public_key_pem`
    (so both signatures cover it), its classical signature verifies under the parent's key, and its
    ML-DSA-87 signature verifies under `q`, over the same payload. -/
def BothVerify (env : DEnv Key Dim Val QK Sig) (ppq : Option QK) (c : DCert Key Dim Val QK Sig) : Prop :=
  ∀ q, ppq = some q →
    c.childPq.isSome = true ∧ env.vc c.parent (payload c) c.sig = true ∧
    ∃ s, c.pqAlg = some .l87 ∧ c.pqSig = some s ∧ env.vq .l87 q (payload c) s = true

theorem dual_acceptance_requires_both (env : DEnv Key Dim Val QK Sig) (rd : Bool) :
    ∀ (pos : Nat) (k : Key) (kq : Option QK) (eff : Scope Dim Val) (cs : List (DCert Key Dim Val QK Sig))
      (tgt : Key) (tq : Option QK) (out : Scope Dim Val),
      DValid env rd pos k kq eff cs tgt tq out → EveryHop (BothVerify env) kq cs :=
  every_hop env rd fun _ _ kq c ⟨hpre, hop, hpq, _⟩ q hq => by
    subst hq
    have hall := allPq_of_pre env rd q c hpre
    simp only [allPq, Bool.and_eq_true] at hall
    have hok : env.vc c.parent (payload c) c.sig = true ∧ c.inWindow = true := by
      have := hop.1; simp only [toCert, Bool.and_eq_true] at this; exact this
    obtain ⟨a, s, ha, hs, hv, rfl⟩ := hpq q rfl
    exact ⟨hall.1.1, hok.1, s, ha, hs, hv⟩

/-! ## 2. No downgrade -/

def stripPqSig (c : DCert Key Dim Val QK Sig) : DCert Key Dim Val QK Sig := { c with pqSig := none }

theorem missing_field_reason (env : DEnv Key Dim Val QK Sig) (rd : Bool) (q : QK) (c : DCert Key Dim Val QK Sig)
    (h : allPq c = false) : preCheck env rd (some q) c = some .dual_signature_required := by
  simp [preCheck, h]

/-- Removing any dual field from a certificate whose parent is dual (the prefix `pre` ends at a key
    with ML-DSA half `q`) fails the path, with `dual_signature_required`. -/
theorem no_downgrade_any_field (env : DEnv Key Dim Val QK Sig) (rd : Bool) (pos : Nat) (k : Key) (kq : Option QK)
    (eff : Scope Dim Val) (pre : List (DCert Key Dim Val QK Sig)) (c : DCert Key Dim Val QK Sig)
    (post : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK) (out : Scope Dim Val)
    (m : Key) (q : QK) (e : Scope Dim Val)
    (hpre : DValid env rd pos k kq eff pre m (some q) e) (hc : allPq c = false) :
    preCheck env rd (some q) c = some .dual_signature_required ∧
    ¬ DValid env rd pos k kq eff (pre ++ c :: post) tgt tq out :=
  ⟨missing_field_reason env rd q c hc,
   rejected_at env rd pos k kq eff pre c post tgt tq out m (some q) e _ hpre (missing_field_reason env rd q c hc)⟩

/-- Stripping `pq_signature` from any certificate whose parent is dual fails the path, with
    `dual_signature_required`, whatever else the certificate carries. -/
theorem no_downgrade (env : DEnv Key Dim Val QK Sig) (rd : Bool) (pos : Nat) (k : Key) (kq : Option QK)
    (eff : Scope Dim Val) (pre : List (DCert Key Dim Val QK Sig)) (c : DCert Key Dim Val QK Sig)
    (post : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK) (out : Scope Dim Val)
    (m : Key) (q : QK) (e : Scope Dim Val)
    (hpre : DValid env rd pos k kq eff pre m (some q) e) :
    preCheck env rd (some q) (stripPqSig c) = some .dual_signature_required ∧
    ¬ DValid env rd pos k kq eff (pre ++ stripPqSig c :: post) tgt tq out :=
  no_downgrade_any_field env rd pos k kq eff pre (stripPqSig c) post tgt tq out m q e hpre
    (by simp [allPq, stripPqSig])

/-- A certificate by a classical parent that carries any dual field fails the path, with
    `pq_without_dual_parent`, under a classical or a dual root. -/
theorem pq_without_dual_parent (env : DEnv Key Dim Val QK Sig) (rd : Bool) (pos : Nat) (k : Key) (kq : Option QK)
    (eff : Scope Dim Val) (pre : List (DCert Key Dim Val QK Sig)) (c : DCert Key Dim Val QK Sig)
    (post : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK) (out : Scope Dim Val)
    (m : Key) (e : Scope Dim Val)
    (hpre : DValid env rd pos k kq eff pre m none e) (hc : hasPq c = true) :
    preCheck env rd none c = some .pq_without_dual_parent ∧
    ¬ DValid env rd pos k kq eff (pre ++ c :: post) tgt tq out := by
  have hr : preCheck env rd none c = some .pq_without_dual_parent := by simp [preCheck, hc]
  exact ⟨hr, rejected_at env rd pos k kq eff pre c post tgt tq out m none e _ hpre hr⟩

/-- Below a dual root, a classical key that certifies fails the path, with `dual_required`. -/
theorem classical_certifier_refused (env : DEnv Key Dim Val QK Sig) (pos : Nat) (k : Key) (kq : Option QK)
    (eff : Scope Dim Val) (pre : List (DCert Key Dim Val QK Sig)) (c : DCert Key Dim Val QK Sig)
    (post : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK) (out : Scope Dim Val)
    (m : Key) (e : Scope Dim Val)
    (hpre : DValid env true pos k kq eff pre m none e) (hc : hasPq c = false) :
    preCheck env true none c = some .dual_required ∧
    ¬ DValid env true pos k kq eff (pre ++ c :: post) tgt tq out := by
  have hr : preCheck env true none c = some .dual_required := by simp [preCheck, hc]
  exact ⟨hr, rejected_at env true pos k kq eff pre c post tgt tq out m none e _ hpre hr⟩

/-! ## 3. Under a dual root every certifying key is dual with ML-DSA-87 -/

/-- On a path accepted under a dual root, every certificate's parent (every key that certifies,
    the root included) is dual, and its ML-DSA half is ML-DSA-87. `hlev`: a suite verifies only
    under a key of its own parameter set (`verifySuite`, `suite_key_mismatch`). -/
theorem dual_root_all_certifiers_dual87 (env : DEnv Key Dim Val QK Sig)
    (hlev : ∀ a q p s, env.vq a q p s = true → env.level q = a)
    (root : Key) (rq : QK) (path : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK)
    (out : Scope Dim Val) (h : DResolves env root (some rq) path tgt tq out) :
    env.level rq = .l87 ∧ EveryHop (fun ppq _ => ∃ q, ppq = some q ∧ env.level q = .l87) (some rq) path := by
  refine ⟨h.1 rq rfl, every_hop env true (fun _ _ kq c ⟨hpre, _, hpq, _⟩ => ?_) 0 root (some rq) _ path tgt tq out h.2.2.2⟩
  cases kq with
  | none =>
    cases hc : hasPq c <;> simp [preCheck, hc] at hpre
  | some q =>
    obtain ⟨a, s, _, _, hv, rfl⟩ := hpq q rfl
    exact ⟨q, rfl, hlev _ _ _ _ hv⟩

/-! ## Revocation of the ML-DSA half -/

theorem pq_revocation_complete (env : DEnv Key Dim Val QK Sig) (rd : Bool) :
    ∀ (pos : Nat) (k : Key) (kq : Option QK) (eff : Scope Dim Val) (cs : List (DCert Key Dim Val QK Sig))
      (tgt : Key) (tq : Option QK) (out : Scope Dim Val),
      DValid env rd pos k kq eff cs tgt tq out →
      EveryHop (fun _ c => ∀ q, c.childPq = some (some q) → ¬ env.revokedPq q) kq cs :=
  every_hop env rd fun _ _ _ _ hop => hop.2.2.2

/-! ## 4. Conservative extension of Chain.lean -/

/-- Every accepted dual path is a valid Chain.lean path on its classical half. -/
theorem dual_refines_chain (env : DEnv Key Dim Val QK Sig) (rd : Bool) :
    ∀ (pos : Nat) (k : Key) (kq : Option QK) (eff : Scope Dim Val) (cs : List (DCert Key Dim Val QK Sig))
      (tgt : Key) (tq : Option QK) (out : Scope Dim Val),
      DValid env rd pos k kq eff cs tgt tq out → Valid env.toEnv pos k eff (cs.map (toCert env)) tgt out
  | _, _, _, _, [], _, _, _, ⟨h1, _, h3⟩ => ⟨h1, h3⟩
  | pos, _, _, _, _ :: cs, tgt, tq, out, ⟨hp, hop, hv⟩ =>
    ⟨hp, hop.2.1, dual_refines_chain env rd (pos + 1) _ _ _ cs tgt tq out hv⟩

/-- So a dual resolution is a Chain.lean resolution: `no_amplification`, `revocation_complete`,
    `resolved_unrevoked` and `statement_authority_from_root` apply to every dual chain. -/
theorem dual_resolves_chain (env : DEnv Key Dim Val QK Sig) (root : Key) (rootPq : Option QK)
    (path : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK) (out : Scope Dim Val)
    (h : DResolves env root rootPq path tgt tq out) :
    Resolves env.toEnv root (path.map (toCert env)) tgt out :=
  ⟨h.2.1, dual_refines_chain env _ 0 root rootPq _ path tgt tq out h.2.2.2⟩

theorem no_fields (c : DCert Key Dim Val QK Sig) (h : hasPq c = false) :
    c.childPq = none ∧ c.pqAlg = none ∧ c.pqSig = none := by
  simp only [hasPq, Bool.or_eq_false_iff, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

/-- From a classical key under a classical root, a dual path is accepted exactly when Chain.lean
    accepts its classical half and no certificate carries a dual field; the target is classical. -/
theorem classical_conservative (env : DEnv Key Dim Val QK Sig) :
    ∀ (pos : Nat) (k : Key) (eff : Scope Dim Val) (cs : List (DCert Key Dim Val QK Sig))
      (tgt : Key) (tq : Option QK) (out : Scope Dim Val),
      DValid env false pos k none eff cs tgt tq out ↔
      (Valid env.toEnv pos k eff (cs.map (toCert env)) tgt out ∧ (∀ c ∈ cs, hasPq c = false) ∧ tq = none)
  | _, _, _, [], _, _, _ => by
    constructor
    · rintro ⟨h1, h2, h3⟩; exact ⟨⟨h1, h3⟩, by simp, h2⟩
    · rintro ⟨⟨h1, h3⟩, _, h2⟩; exact ⟨h1, h2, h3⟩
  | pos, k, eff, c :: cs, tgt, tq, out => by
    constructor
    · rintro ⟨hp, ⟨hpre, hop, _, _⟩, hv⟩
      have hc : hasPq c = false := by
        cases hc : hasPq c
        · rfl
        · simp [preCheck, hc] at hpre
      have hn : nextPq c = none := by simp [nextPq, (no_fields c hc).1]
      rw [hn] at hv
      obtain ⟨hv', hall, htq⟩ := (classical_conservative env (pos + 1) _ _ cs tgt tq out).mp hv
      refine ⟨⟨hp, hop, hv'⟩, ?_, htq⟩
      intro c' hc'
      rcases List.mem_cons.mp hc' with rfl | hin
      · exact hc
      · exact hall c' hin
    · rintro ⟨⟨hp, hop, hv'⟩, hall, htq⟩
      have hc : hasPq c = false := hall c (List.mem_cons_self ..)
      have hf := no_fields c hc
      have hn : nextPq c = none := by simp [nextPq, hf.1]
      have hd : DHop env false eff pos none c := by
        refine ⟨by simp [preCheck, hc], hop, ?_, ?_⟩
        · intro q h; cases h
        · intro q h; rw [hf.1] at h; cases h
      refine ⟨hp, hd, ?_⟩
      rw [hn]
      exact (classical_conservative env (pos + 1) _ _ cs tgt tq out).mpr
        ⟨hv', fun c' hin => hall c' (List.mem_cons_of_mem _ hin), htq⟩

/-- Under a classical root, dual resolution is Chain.lean resolution of certificates that carry no
    dual field, and the resolved key is classical: nothing below a classical root is dual. -/
theorem classical_root_conservative (env : DEnv Key Dim Val QK Sig) (root : Key)
    (path : List (DCert Key Dim Val QK Sig)) (tgt : Key) (tq : Option QK) (out : Scope Dim Val) :
    DResolves env root none path tgt tq out ↔
    (Resolves env.toEnv root (path.map (toCert env)) tgt out ∧ (∀ c ∈ path, hasPq c = false) ∧ tq = none) := by
  constructor
  · rintro ⟨_, hr, _, hv⟩
    obtain ⟨hv', hall, htq⟩ := (classical_conservative env 0 root _ path tgt tq out).mp hv
    exact ⟨⟨hr, hv'⟩, hall, htq⟩
  · rintro ⟨⟨hr, hv'⟩, hall, htq⟩
    refine ⟨?_, hr, ?_, (classical_conservative env 0 root _ path tgt tq out).mpr ⟨hv', hall, htq⟩⟩
    · intro q h; cases h
    · intro q h; cases h

/-! ## A dual chain that resolves: dual root → dual intermediate → classical witness -/

namespace Ex

/-- Every signature verifies; an ML-DSA signature only with suite ML-DSA-87; every key ML-DSA-87. -/
def env : DEnv Nat Nat Nat Unit Unit :=
  { contains := fun _ a b => a = b, revokedKey := fun _ => False, revokedCert := fun _ => False,
    stmt := fun _ => False, rootOnlyStatement := true,
    vc := fun _ _ _ => true, vq := fun a _ _ _ => a == .l87, level := fun _ => .l87,
    pqKeyOk := fun _ => true, revokedPq := fun _ => False }

/-- root 0 (dual) → intermediate 1, dual. -/
def c1 : DCert Nat Nat Nat Unit Unit := ⟨0, 1, fun _ => none, some (some ()), some .l87, some (), (), true, 1⟩
/-- intermediate 1 → witness 2, classical (`child_pq_public_key_pem: null`). -/
def c2 : DCert Nat Nat Nat Unit Unit := ⟨1, 2, fun _ => none, some none, some .l87, some (), (), true, 2⟩

theorem dual_chain_resolves : DResolves env 0 (some ()) [c1, c2] 2 none (fun _ => none) := by
  refine ⟨fun _ _ => rfl, id, fun _ _ h => h, rfl, ?_, rfl, ?_, rfl, rfl, ?_⟩
  · refine ⟨rfl, ⟨rfl, id, id, fun _ _ _ h _ => by simp [toCert, c1] at h, fun _ _ _ _ h => h.elim⟩,
      fun q _ => ⟨.l87, (), rfl, rfl, rfl, rfl⟩, fun _ _ h => h⟩
  · refine ⟨rfl, ⟨rfl, id, id, fun _ _ _ h _ => by simp [toCert, c2] at h, fun _ _ _ _ h => h.elim⟩,
      fun q _ => ⟨.l87, (), rfl, rfl, rfl, rfl⟩, fun _ h => by simp [c2] at h⟩
  · funext d; simp [merge, c1, c2]

/-- And stripping `pq_signature` from the witness's certificate fails it. -/
theorem stripped_witness_refused :
    ¬ DValid env true 0 0 (some ()) (fun _ => none) ([c1] ++ stripPqSig c2 :: []) 2 none (fun _ => none) :=
  (no_downgrade env true 0 0 (some ()) _ [c1] c2 [] 2 none _ 1 () (merge (fun _ => none) c1.scope)
    (dual_chain_resolves.2.2.2 |> fun ⟨hp, hop, _⟩ => ⟨hp, hop, rfl, rfl, rfl⟩)).2

end Ex

end DualChain

#print axioms DualChain.dual_acceptance_requires_both
#print axioms DualChain.no_downgrade
#print axioms DualChain.no_downgrade_any_field
#print axioms DualChain.pq_without_dual_parent
#print axioms DualChain.classical_certifier_refused
#print axioms DualChain.dual_root_all_certifiers_dual87
#print axioms DualChain.pq_revocation_complete
#print axioms DualChain.dual_refines_chain
#print axioms DualChain.dual_resolves_chain
#print axioms DualChain.classical_root_conservative
#print axioms DualChain.Ex.dual_chain_resolves
#print axioms DualChain.Ex.stripped_witness_refused
