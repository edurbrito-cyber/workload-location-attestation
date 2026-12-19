import Lean.Elab.Tactic.Omega

/- Conditional composition lemmas. The radio, cryptography, metric, clock
   calibration and physical attachment premises are explicit hypotheses.
   This does not verify a PHY, C implementation or a real-number clock model. -/
namespace EraLocation

abbrev Witness := Fin 4

def region {P : Type} (dist : P → P → Nat) (anchor : Witness → P)
    (bound : Witness → Nat) (x : P) : Prop :=
  ∀ i, dist x (anchor i) ≤ bound i

theorem region_contains_actual {P : Type} (dist : P → P → Nat)
    (anchor : Witness → P) (bound : Witness → Nat) (actual : P)
    (valid : ∀ i, dist actual (anchor i) ≤ bound i) :
    region dist anchor bound actual := valid

theorem enlarging_bounds_enlarges_region {P : Type} (dist : P → P → Nat)
    (anchor : Witness → P) (small large : Witness → Nat)
    (increase : ∀ i, small i ≤ large i) (x : P)
    (inside : region dist anchor small x) : region dist anchor large x := by
  intro i
  exact Nat.le_trans (inside i) (increase i)

theorem interval_expansion {P : Type} (dist : P → P → Nat)
    (anchor observed current : P) (bound motion : Nat)
    (observation : dist observed anchor ≤ bound)
    (movement : dist current observed ≤ motion)
    (triangle : dist current anchor ≤ dist current observed + dist observed anchor) :
    dist current anchor ≤ bound + motion := by omega

theorem attachment_containment {P : Type} (dist : P → P → Nat)
    (anchor : Witness → P) (bound : Witness → Nat) (zone : P → Prop)
    (actual processor : P) (delta : Nat)
    (valid : region dist anchor bound actual)
    (attachment : dist processor actual ≤ delta)
    (containment : ∀ s h, region dist anchor bound s → dist h s ≤ delta → zone h) :
    zone processor := containment actual processor valid attachment

/- Distance is represented by an integer propagation-time abstraction.
   Establishing the conservative conversion from physical timestamps to these
   inequalities remains a radio/backend obligation. -/
theorem corrected_round_trip_upper (flight actualRound actualReply roundUpper replyLower : Nat)
    (propagation : 2 * flight + actualReply ≤ actualRound)
    (roundValid : actualRound ≤ roundUpper)
    (replyValid : replyLower ≤ actualReply) :
    flight ≤ (roundUpper - replyLower + 1) / 2 := by omega

theorem two_valid_legs (flight first second : Nat)
    (left : flight ≤ first) (right : flight ≤ second) :
    flight ≤ min first second := by omega

/- Active/passive witness durations expressed in common propagation-time
   units. This eliminates responder turnaround algebraically. It does not
   establish that both witnesses authenticated and timestamped the same RF
   events, or solve the resulting hyperbolic containment problem. -/
theorem passive_turnaround_cancellation
    (active passive toActive toPassive betweenWitnesses turnaround : Int)
    (activeEvents : active = 2*toActive + turnaround)
    (passiveEvents : passive = toActive + toPassive - betweenWitnesses + turnaround) :
    toPassive-toActive = betweenWitnesses+passive-active := by omega

/- One possibly false measurement requires the UNION of feasible regions
   from candidate honest triples. Selecting the most convenient triple is
   insufficient. This is an optional extension, not an implemented fault claim. -/
def robustRegion {P : Type} (dist : P → P → Nat) (anchor : Witness → P)
    (bound : Witness → Nat) (x : P) : Prop :=
  ∃ omitted : Witness, ∀ i, i ≠ omitted → dist x (anchor i) ≤ bound i

theorem at_most_one_bad_contains_actual {P : Type} (dist : P → P → Nat)
    (anchor : Witness → P) (bound : Witness → Nat) (actual : P)
    (validExcept : ∃ faulty : Witness, ∀ i, i ≠ faulty → dist actual (anchor i) ≤ bound i) :
    robustRegion dist anchor bound actual := validExcept

theorem robust_containment_sound {P : Type} (dist : P → P → Nat)
    (anchor : Witness → P) (bound : Witness → Nat) (zone : P → Prop)
    (actual : P)
    (validExcept : ∃ faulty : Witness, ∀ i, i ≠ faulty → dist actual (anchor i) ≤ bound i)
    (allCandidatesInside : ∀ x, robustRegion dist anchor bound x → zone x) :
    zone actual := allCandidatesInside actual validExcept

theorem robust_dominates_full_intersection {P : Type} (dist : P → P → Nat)
    (anchor : Witness → P) (bound : Witness → Nat) (x : P)
    (inside : region dist anchor bound x) : robustRegion dist anchor bound x := by
  exact ⟨0, fun i _ => inside i⟩

def natDistance (x y : Nat) : Nat := (x-y)+(y-x)
def exampleAnchor (i : Witness) : Nat := i.val
def exampleBound (i : Witness) : Nat := if i.val = 0 then 0 else 10-i.val

theorem bad_measurement_excludes_true_position :
    ¬ region natDistance exampleAnchor exampleBound 10 := by
  intro h
  have zero := h 0
  simp [natDistance,exampleAnchor,exampleBound] at zero

theorem honest_three_still_allow_true_position :
    robustRegion natDistance exampleAnchor exampleBound 10 := by
  refine ⟨0, ?_⟩
  intro i different
  have range := i.isLt
  have nonzero : i.val ≠ 0 := by
    intro eq
    apply different
    exact Fin.ext eq
  simp [natDistance,exampleAnchor,exampleBound,nonzero]
  omega

theorem signed_context_requires_injective_binding {M D : Type}
    (binding : M → D) (injective : ∀ a b, binding a = binding b → a=b)
    (expected submitted : M) (matching : binding submitted = binding expected) :
    submitted = expected := injective submitted expected matching

#print axioms region_contains_actual
#print axioms enlarging_bounds_enlarges_region
#print axioms interval_expansion
#print axioms attachment_containment
#print axioms corrected_round_trip_upper
#print axioms two_valid_legs
#print axioms passive_turnaround_cancellation
#print axioms at_most_one_bad_contains_actual
#print axioms robust_containment_sound
#print axioms robust_dominates_full_intersection
#print axioms bad_measurement_excludes_true_position
#print axioms honest_three_still_allow_true_position
#print axioms signed_context_requires_injective_binding

/- Alternative DS-TWR ratio premises. Here u=poll+response propagation,
   v=response+final propagation, and da/db are actual turnaround durations.
   The inequalities are integer, denominator-cleared statements. Extending
   them to a clock model, calibrated radio markers and authenticated common
   frames remains an explicit backend obligation. -/
theorem weighted_clock_lower (a b lower u v : Nat)
    (ha : lower ≤ a) (hb : lower ≤ b) :
    lower * (a*u+b*v) ≤ a*b*(u+v) := by
  have hu : lower*a*u ≤ a*b*u := by
    have h := Nat.mul_le_mul_right u (Nat.mul_le_mul_left a hb)
    simpa only [Nat.mul_comm lower a] using h
  have hv := Nat.mul_le_mul_right v (Nat.mul_le_mul_right b ha)
  calc
    lower*(a*u+b*v) = lower*a*u+lower*b*v := by simp [Nat.mul_add, Nat.mul_assoc]
    _ ≤ a*b*u+a*b*v := Nat.add_le_add hu hv
    _ = a*b*(u+v) := by rw [Nat.mul_add]

theorem excess_paths_ratio_upper (flight u v da db : Nat)
    (hu : 2*flight ≤ u) (hv : 2*flight ≤ v) :
    flight*(u+v+2*da+2*db) ≤ (u+db)*(v+da)-da*db := by
  have left : 2*(flight*v) ≤ u*v := by
    simpa only [Nat.mul_assoc] using Nat.mul_le_mul_right v hu
  have right : 2*(flight*u) ≤ u*v := by
    have h := Nat.mul_le_mul_left u hv
    simpa only [Nat.mul_assoc, Nat.mul_left_comm, Nat.mul_comm] using h
  have product : flight*u+flight*v ≤ u*v := by omega
  have first : flight*(2*da) ≤ u*da := by
    simpa only [Nat.mul_assoc, Nat.mul_left_comm, Nat.mul_comm] using Nat.mul_le_mul_right da hu
  have second : flight*(2*db) ≤ v*db := by
    simpa only [Nat.mul_assoc, Nat.mul_left_comm, Nat.mul_comm] using Nat.mul_le_mul_right db hv
  have sum := Nat.add_le_add (Nat.add_le_add product first) second
  have expansion : (u+db)*(v+da) = u*v+u*da+v*db+da*db := by
    simp only [Nat.add_mul, Nat.mul_add]
    ac_rfl
  rw [expansion, Nat.add_sub_cancel]
  simpa only [Nat.mul_add] using sum


#print axioms weighted_clock_lower
#print axioms excess_paths_ratio_upper

/- Exact algebra for uniform one-sided timestamp error. This is a
   denominator-cleared identity. Rate constancy, error magnitude and RF
   security remain explicit external premises, with no physical theorem. -/
theorem uniform_allowance_numerator (a b c d e : Int) :
    (a+e)*(b+e)-(c-e)*(d-e) = (a*b-c*d)+e*(a+b+c+d) := by
  simp only [Int.add_mul, Int.mul_add, Int.sub_mul, Int.mul_sub]
  simp only [Int.mul_comm a e, Int.mul_comm c e]
  omega

theorem uniform_allowance_denominator (a b c d e : Int) :
    (a+e)+(b+e)+(c-e)+(d-e) = a+b+c+d := by omega

#print axioms uniform_allowance_numerator
#print axioms uniform_allowance_denominator

/- A concrete benefit of four constraints when EVERY triple intersection
   is contained in the zone. An outside prover must violate two constraints.
   This supplies no independence or numerical receiver failure probability. -/
theorem robust_outside_requires_two_invalid_bounds {P : Type}
    (dist : P → P → Nat) (anchor : Witness → P) (bound : Witness → Nat)
    (zone : P → Prop) (actual : P)
    (outside : ¬ zone actual)
    (cover : ∀ x, robustRegion dist anchor bound x → zone x) :
    ∃ i j : Witness, i ≠ j ∧ ¬ dist actual (anchor i) ≤ bound i ∧
      ¬ dist actual (anchor j) ≤ bound j := by
  classical
  have noRobust : ¬ robustRegion dist anchor bound actual := fun h => outside (cover actual h)
  have notAll : ¬ (∀ i, dist actual (anchor i) ≤ bound i) := by
    intro all
    exact noRobust ⟨0, fun i _ => all i⟩
  obtain ⟨i, hi⟩ := Classical.not_forall.mp notAll
  have notOthers : ¬ (∀ j, j ≠ i → dist actual (anchor j) ≤ bound j) := by
    intro all
    exact noRobust ⟨i, all⟩
  obtain ⟨j, hj⟩ := Classical.not_forall.mp notOthers
  by_cases different : j ≠ i
  · exact ⟨i,j,Ne.symm different,hi,fun valid => hj (fun _ => valid)⟩
  · exact False.elim (hj (fun neq => False.elim (different neq)))

#print axioms robust_outside_requires_two_invalid_bounds

end EraLocation
