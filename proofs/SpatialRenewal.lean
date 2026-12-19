import Lean.Elab.Tactic.Omega

/- Conditional spatial/temporal composition and cutoff logic.
   RF validity, clock bounds, cryptography and consensus are hypotheses.
   No real-number oscillator model or implementation refinement is proved. -/
namespace EraSpatialRenewal

theorem disjoint_region_contradicts_location {P : Type}
    (possible zone : P → Prop) (actual : P)
    (contained : possible actual)
    (disjoint : ∀ p, possible p → ¬ zone p) : ¬ zone actual :=
  disjoint actual contained

theorem insufficient_certificate_is_not_relocation {P : Type}
    (possible zone : P → Prop) (actual other : P)
    (actualInside : possible actual ∧ zone actual)
    (otherOutside : possible other ∧ ¬ zone other) :
    (¬ ∀ p, possible p → zone p) ∧ zone actual := by
  constructor
  · intro allInside
    exact otherOutside.2 (allInside other otherOutside.1)
  · exact actualInside.2

theorem contiguous_coverage (covered : Nat → Prop) (first middle last : Nat)
    (prior : ∀ t, first ≤ t → t ≤ middle → covered t)
    (next : ∀ t, middle ≤ t → t ≤ last → covered t) :
    ∀ t, first ≤ t → t ≤ last → covered t := by
  intro t start finish
  by_cases h : t ≤ middle
  · exact prior t start h
  · exact next t (by omega) finish

theorem freshness_from_permit (observation age permit now : Nat)
    (horizon : permit ≤ observation+age) (admitted : now ≤ permit) :
    now-observation ≤ age := by omega

theorem discrepancy_budget (variation duration durationBound marker budget : Nat)
    (timeBound : duration ≤ durationBound)
    (allowance : variation*durationBound+marker ≤ budget) :
    variation*duration+marker ≤ budget := by
  exact Nat.le_trans (Nat.add_le_add_right (Nat.mul_le_mul_left variation timeBound) marker) allowance

theorem two_honest_clock_signers (a b c faulty : Fin 4)
    (ab : a ≠ b) (ac : a ≠ c) (bc : b ≠ c) :
    (a ≠ faulty ∧ b ≠ faulty) ∨
    (a ≠ faulty ∧ c ≠ faulty) ∨
    (b ≠ faulty ∧ c ≠ faulty) := by
  by_cases ha : a = faulty
  · right; right
    constructor
    · intro hb; exact ab (ha.trans hb.symm)
    · intro hc; exact ac (ha.trans hc.symm)
  · by_cases hb : b = faulty
    · right; left
      constructor
      · exact ha
      · intro hc; exact bc (hb.trans hc.symm)
    · exact Or.inl ⟨ha,hb⟩

theorem honest_clock_cutoff_passed (lower deadline actualTime : Nat)
    (honestInterval : lower ≤ actualTime) (cut : deadline ≤ lower) :
    deadline ≤ actualTime := Nat.le_trans cut honestInterval

#print axioms disjoint_region_contradicts_location
#print axioms insufficient_certificate_is_not_relocation
#print axioms contiguous_coverage
#print axioms freshness_from_permit
#print axioms discrepancy_budget
#print axioms two_honest_clock_signers
#print axioms honest_clock_cutoff_passed
end EraSpatialRenewal
