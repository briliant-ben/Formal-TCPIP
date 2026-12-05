import Approved
import StackCert
import PresPart1

set_option maxRecDepth 16384
set_option maxHeartbeats 1200000

namespace TimedProof
open Approved FormalSpecAgent TypedIR TypedMachine BatchTotality TimerDomain TimedObligations StackCert PresPart1

private def targetsValid : Bool :=
  model.rules.all (fun r => declaredStates.contains r.target)

private def armsValid : Bool :=
  model.rules.all (fun r => r.actions.all fun a =>
    match a with
    | .arm id _ => declaredTimers.contains id
    | _ => true)

private theorem all_drop_of_take {α : Type} (p : α → Bool) (xs : List α) (lo n : Nat)
    (ht : ((xs.drop lo).take n).all p = true)
    (hd : (xs.drop (lo + n)).all p = true) :
    (xs.drop lo).all p = true := by
  have hsplit : xs.drop lo = (xs.drop lo).take n ++ (xs.drop lo).drop n :=
    (List.take_append_drop n (xs.drop lo)).symm
  rw [hsplit, List.all_append, List.drop_drop]
  exact Bool.and_eq_true_iff.mpr ⟨ht, by simpa [Nat.add_comm] using hd⟩

private theorem pres_c4 : chunkOk 120 30 = true := by decide +kernel
private theorem pres_c5 : chunkOk 150 30 = true := by decide +kernel
private theorem pres_c6 : chunkOk 180 30 = true := by decide +kernel
private theorem pres_tail : ((rawChecks model declaredTimers).drop 210).all checkItem = true := by decide +kernel

private theorem pres_all_ok : (rawChecks model declaredTimers).all checkItem = true := by
  have h0 : ((rawChecks model declaredTimers).drop 0).all checkItem = true :=
    all_drop_of_take checkItem _ 0 30 pres_c0 <|
    all_drop_of_take checkItem _ 30 30 pres_c1 <|
    all_drop_of_take checkItem _ 60 30 pres_c2 <|
    all_drop_of_take checkItem _ 90 30 pres_c3 <|
    all_drop_of_take checkItem _ 120 30 pres_c4 <|
    all_drop_of_take checkItem _ 150 30 pres_c5 <|
    all_drop_of_take checkItem _ 180 30 pres_c6 pres_tail
  simpa using h0

theorem initial : Approved.initial_admitted := by
  refine ⟨rfl, by decide, ?_, ?_⟩
  · intro entry member
    change entry ∈ ([] : List TimerEntry) at member
    simp at member
  · apply (TimerRank.wellTimed_iff Approved.initial).mpr
    intro entry member
    change entry ∈ ([] : List TimerEntry) at member
    simp at member

theorem preservation :
    Each (fun p => TypedFiringContracts.FiringPreserves model p.1 p.2) (rawChecks model declaredTimers) :=
  preserves_all model declaredTimers pres_all_ok

theorem timers : TimerContracts model declaredStates declaredTimers :=
  timer_contracts_from_checks model declaredStates declaredTimers
    (by
      have checked : targetsValid = true := by decide +kernel
      intro r member
      exact List.contains_iff_mem.mp (List.all_eq_true.mp checked r member))
    (by
      have checked : armsValid = true := by decide +kernel
      intro r member timer delay armed
      exact List.contains_iff_mem.mp (List.all_eq_true.mp (List.all_eq_true.mp checked r member)
        (.arm timer delay) armed))
    (by decide +kernel)
    (covers_all model declaredStates declaredTimers (by decide +kernel))
    preservation
    (conflicts_all model (by decide +kernel))

end TimedProof
