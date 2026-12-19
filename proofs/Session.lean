import Lean.Elab.Tactic.Omega

/- Renewal admission after the first covered checkpoint.
   Finality validity is supplied by an accepted consensus adapter.
   Digests, clock bounds, physical contracts and execution truth are abstract.
   This file proves no BFT algorithm, RF security or implementation refinement. -/
namespace EraSession

structure State where
  session : Nat
  nextRound : Nat
  anchor : Nat
  coveredPrefix : Bool
  expires : Nat
  deriving DecidableEq

structure Certificate where
  session : Nat
  round : Nat
  predecessor : Nat
  valueAnchor : Nat
  supported : Bool
  expires : Nat
  finalityValid : Bool
  proofEncoding : Nat
  deriving DecidableEq

def advance (s : State) (c : Certificate) : Option State :=
  if c.finalityValid && c.session == s.session &&
      c.round == s.nextRound && c.predecessor == s.anchor then
    some ⟨s.session, s.nextRound + 1, c.valueAnchor,
      s.coveredPrefix && c.supported, c.expires⟩
  else none

def mayOpen (s : State) (referenceTimeUpper : Nat) : Prop :=
  s.coveredPrefix = true ∧ referenceTimeUpper ≤ s.expires

theorem finality_required (s next : State) (c : Certificate)
    (accepted : advance s c = some next) : c.finalityValid = true := by
  unfold advance at accepted
  split at accepted
  · rename_i h
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    exact h.1.1.1
  · simp_all

theorem accepted_round_matches (s next : State) (c : Certificate)
    (accepted : advance s c = some next) : c.round = s.nextRound := by
  unfold advance at accepted
  split at accepted
  · rename_i h
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    exact h.1.2
  · simp_all

theorem accepted_parent_matches (s next : State) (c : Certificate)
    (accepted : advance s c = some next) : c.predecessor = s.anchor := by
  unfold advance at accepted
  split at accepted
  · rename_i h
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    exact h.2
  · simp_all

theorem round_increments (s next : State) (c : Certificate)
    (accepted : advance s c = some next) : next.nextRound = s.nextRound + 1 := by
  unfold advance at accepted
  split at accepted
  · have h := congrArg State.nextRound (Option.some.inj accepted)
    exact h.symm
  · simp_all

theorem replay_rejected (s next : State) (c : Certificate)
    (accepted : advance s c = some next) : advance next c = none := by
  have same := accepted_round_matches s next c accepted
  have inc := round_increments s next c accepted
  have different : c.round ≠ next.nextRound := by omega
  simp [advance, different]

theorem gap_persists (s next : State) (c : Certificate)
    (accepted : advance s c = some next)
    (gap : s.coveredPrefix = false) : next.coveredPrefix = false := by
  unfold advance at accepted
  split at accepted
  · have h := congrArg State.coveredPrefix (Option.some.inj accepted)
    simp [gap] at h
    exact h
  · simp_all

theorem negative_cannot_renew (s next : State) (c : Certificate)
    (accepted : advance s c = some next)
    (negative : c.supported = false) (nowUpper : Nat) : ¬ mayOpen next nowUpper := by
  unfold advance at accepted
  split at accepted
  · have h := congrArg State.coveredPrefix (Option.some.inj accepted)
    simp [negative] at h
    simp [mayOpen, h]
  · simp_all

theorem expiry_not_reset_by_delivery (s next : State) (c : Certificate)
    (accepted : advance s c = some next)
    (nowUpper : Nat) (late : c.expires < nowUpper) : ¬ mayOpen next nowUpper := by
  unfold advance at accepted
  split at accepted
  · have h := congrArg State.expires (Option.some.inj accepted)
    simp only at h
    unfold mayOpen
    omega
  · simp_all

theorem proof_encoding_irrelevant (s : State) (c : Certificate) (p q : Nat) :
    advance s {c with proofEncoding := p} =
      advance s {c with proofEncoding := q} := by rfl

#print axioms finality_required
#print axioms accepted_round_matches
#print axioms accepted_parent_matches
#print axioms round_increments
#print axioms replay_rejected
#print axioms gap_persists
#print axioms negative_cannot_renew
#print axioms expiry_not_reset_by_delivery
#print axioms proof_encoding_irrelevant
end EraSession
