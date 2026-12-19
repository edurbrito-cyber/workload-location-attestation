import Lean.Elab.Tactic.Omega

/- Abstract counterpart of the paper's conditional composition argument.
   Distances use a conservative integer abstraction. Establishing that
   abstraction from physical RF/clock measurements is a hypothesis.
   Runtime evidence implies execution only under the approved-stack contract.
   This file verifies no cryptography, implementation refinement or PHY. -/
namespace EraCompletedClaim

def Region {P Cell : Type} (distance : P → P → Nat)
    (witness : Fin 4 → P) (upper movement : Cell → Fin 4 → Nat)
    (cell : Cell) (point : P) : Prop :=
  ∀ i, distance point (witness i) ≤ upper cell i + movement cell i

theorem observed_and_motion_imply_region {P Cell Time : Type}
    (distance : P → P → Nat) (witness : Fin 4 → P)
    (upper movement : Cell → Fin 4 → Nat)
    (observed : Cell → Fin 4 → P) (responder : Time → P)
    (accepted : Cell → Prop) (inCell : Cell → Time → Prop)
    (triangle : ∀ a b c, distance a c ≤ distance a b + distance b c)
    (measurement : ∀ cell, accepted cell → ∀ i,
      distance (observed cell i) (witness i) ≤ upper cell i)
    (motion : ∀ cell time, accepted cell → inCell cell time → ∀ i,
      distance (responder time) (observed cell i) ≤ movement cell i)
    (cell : Cell) (time : Time) (valid : accepted cell) (within : inCell cell time) :
    Region distance witness upper movement cell (responder time) := by
  intro i
  calc
    distance (responder time) (witness i) ≤
        distance (responder time) (observed cell i) +
        distance (observed cell i) (witness i) := triangle _ _ _
    _ ≤ movement cell i + upper cell i :=
      Nat.add_le_add (motion cell time valid within i) (measurement cell valid i)
    _ = upper cell i + movement cell i := Nat.add_comm _ _

theorem supported_closure_implies_completed_claim {P Cell Time Processor : Type}
    (distance : P → P → Nat) (witness : Fin 4 → P)
    (upper movement : Cell → Fin 4 → Nat)
    (observed : Cell → Fin 4 → P) (responder : Time → P)
    (processorPosition : Processor → Time → P)
    (participates : Processor → Prop) (zone : P → Prop) (interval : Time → Prop)
    (accepted : Cell → Prop) (inCell : Cell → Time → Prop)
    (delta : Nat) (runtimeEvidence executionTruth : Prop)
    (records : runtimeEvidence)
    (faithfulExecution : runtimeEvidence → executionTruth)
    (coverage : ∀ time, interval time → ∃ cell, accepted cell ∧ inCell cell time)
    (triangle : ∀ a b c, distance a c ≤ distance a b + distance b c)
    (measurement : ∀ cell, accepted cell → ∀ i,
      distance (observed cell i) (witness i) ≤ upper cell i)
    (motion : ∀ cell time, accepted cell → inCell cell time → ∀ i,
      distance (responder time) (observed cell i) ≤ movement cell i)
    (attachment : ∀ processor time, participates processor → interval time →
      distance (processorPosition processor time) (responder time) ≤ delta)
    (containment : ∀ cell point processor, accepted cell →
      Region distance witness upper movement cell point →
      distance processor point ≤ delta → zone processor) :
    executionTruth ∧ ∀ processor time, participates processor → interval time →
      zone (processorPosition processor time) := by
  constructor
  · exact faithfulExecution records
  · intro processor time participating coveredTime
    obtain ⟨cell, acceptedCell, insideCell⟩ := coverage time coveredTime
    have possible := observed_and_motion_imply_region distance witness upper movement
      observed responder accepted inCell triangle measurement motion
      cell time acceptedCell insideCell
    exact containment cell (responder time) (processorPosition processor time)
      acceptedCell possible (attachment processor time participating coveredTime)

#print axioms observed_and_motion_imply_region
#print axioms supported_closure_implies_completed_claim
end EraCompletedClaim
