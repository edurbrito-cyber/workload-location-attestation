/- Arithmetic obligations for offline integrity reappraisal.
   Signature, journal completeness, clock meaning and delay bounds are hypotheses.
   This is not a refinement proof of the Python implementation. -/
import Std

namespace EraIntegrity

def earliest (receiptLower detection reporting : Int) : Int :=
  receiptLower - reporting - detection

theorem earliest_is_conservative
    (change receipt receiptLower detection reporting : Int)
    (bracket : receiptLower ≤ receipt)
    (bounded : receipt ≤ change + detection + reporting) :
    earliest receiptLower detection reporting ≤ change := by
  unfold earliest
  omega

theorem future_report_cannot_reach_closed_interval
    (finish cutoff receipt receiptLower detection reporting width : Int)
    (closed : finish + detection + reporting + width ≤ cutoff)
    (future : cutoff < receipt)
    (uncertainty : receipt - width ≤ receiptLower) :
    finish < earliest receiptLower detection reporting := by
  unfold earliest
  omega

def retainedAfterRecovery (start recoveryUpper t : Int) : Prop :=
  t < start ∨ recoveryUpper < t

theorem recovery_keeps_gap (start recoveryUpper t : Int)
    (afterLoss : start ≤ t) (beforeRecovery : t ≤ recoveryUpper) :
    ¬ retainedAfterRecovery start recoveryUpper t := by
  unfold retainedAfterRecovery
  omega

theorem closed_loss_endpoint_is_withdrawn (start recoveryUpper : Int)
    (ordered : start ≤ recoveryUpper) :
    ¬ retainedAfterRecovery start recoveryUpper start := by
  exact recovery_keeps_gap start recoveryUpper start (Int.le_refl _) ordered

#print axioms earliest_is_conservative
#print axioms future_report_cannot_reach_closed_interval
#print axioms recovery_keeps_gap
#print axioms closed_loss_endpoint_is_withdrawn
end EraIntegrity
