import Lean.Elab.Tactic.Omega
/- Abstract ordering/replay skeleton. Authentication is a premise and digest
   values are abstract. This is not an ECDSA/hash or C-refinement proof. -/
namespace EraChain
structure State where
  index : Nat
  head : Nat
  deriving DecidableEq
structure Receipt where
  index : Nat
  predecessor : Nat
  successor : Nat
  authenticated : Bool
  deriving DecidableEq

def advance (s : State) (r : Receipt) : Option State :=
  if r.authenticated && r.index == s.index && r.predecessor == s.head && s.index < 4
  then some ⟨s.index+1,r.successor⟩ else none

theorem advance_increments (s next : State) (r : Receipt)
    (accepted : advance s r = some next) : next.index = s.index+1 := by
  unfold advance at accepted
  split at accepted
  · have h := congrArg State.index (Option.some.inj accepted)
    exact h.symm
  · simp_all

theorem replay_after_advance_rejected (s next : State) (r : Receipt)
    (accepted : advance s r = some next) : advance next r = none := by
  unfold advance at accepted
  split at accepted
  · rename_i h
    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
    simp only [Option.some.injEq] at accepted
    subst next
    have different : r.index ≠ s.index+1 := by
      have eq := h.1.1.2
      omega
    simp [advance,different]
  · simp_all

theorem successful_advance_needs_authentication (s next : State) (r : Receipt)
    (accepted : advance s r = some next) : r.authenticated = true := by
  unfold advance at accepted
  split at accepted
  · rename_i h
    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
    exact h.1.1.1
  · simp_all

theorem completion_needs_four_advances (s0 s1 s2 s3 s4 : State)
    (r0 r1 r2 r3 : Receipt) (start : s0.index=0)
    (h0 : advance s0 r0=some s1) (h1 : advance s1 r1=some s2)
    (h2 : advance s2 r2=some s3) (h3 : advance s3 r3=some s4) : s4.index=4 := by
  have a := advance_increments s0 s1 r0 h0
  have b := advance_increments s1 s2 r1 h1
  have c := advance_increments s2 s3 r2 h2
  have d := advance_increments s3 s4 r3 h3
  omega
#print axioms advance_increments
#print axioms replay_after_advance_rejected
#print axioms successful_advance_needs_authentication
#print axioms completion_needs_four_advances
end EraChain
