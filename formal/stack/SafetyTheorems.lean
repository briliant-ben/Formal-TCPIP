import TimedObligations
import BatchTotality
import BatchMachine

namespace FormalSpecAgent.SafetyTheorems

open FormalSpecAgent TypedIR TypedMachine BatchMachine BatchTotality
open TimerRank TimerDomain TimedObligations TypedFiringContracts BatchPreservation

inductive TraceStep (model : Model) : Snapshot → Snapshot → Prop where
  | advance {s : Snapshot} {limit : Int} {batch : Batch}
      (bound : s.now ≤ limit)
      (executed : BatchMachine.advance model s limit = .ok batch) :
      TraceStep model s batch.after
  | dispatch_ok {s : Snapshot} {limit : Int} {event : Nat} {fields : Values} {batch : Batch}
      (allowed : event ∈ model.externalEvents)
      (bound : s.now ≤ limit)
      (executed : BatchMachine.dispatch model s event fields limit = .ok batch) :
      TraceStep model s batch.after
  | dispatch_rollback {s : Snapshot} {limit : Int} {event : Nat} {fields : Values}
      (allowed : event ∈ model.externalEvents)
      (bound : s.now ≤ limit)
      (uncovered : BatchMachine.dispatch model s event fields limit = .error .uncovered) :
      TraceStep model s (BatchMachine.rollback s (.error .uncovered))

inductive Reachable (model : Model) (init : Snapshot) : Snapshot → Prop where
  | refl : Reachable model init init
  | step {s s' : Snapshot} :
      Reachable model init s → TraceStep model s s' → Reachable model init s'

theorem trace_step_preserves_admitted
    (model : Model) (states ids : List Nat)
    (timers : TimerContracts model states ids)
    (pres : Each (fun p => FiringPreserves model p.1 p.2) (rawChecks model ids))
    {s s' : Snapshot}
    (hAdm : Admitted model states ids s)
    (hStep : TraceStep model s s') :
    Admitted model states ids s' ∧ s.now ≤ s'.now := by
  cases hStep with
  | advance bound executed =>
    obtain ⟨b, hbOk, hDrained, _⟩ :=
      advance_total_with_timers model states ids _ timers s hAdm bound
    have hEq : b = _ := Except.ok.inj (hbOk.symm.trans executed)
    subst hEq
    refine ⟨hDrained.admitted, ?_⟩
    rw [hDrained.atLimit]
    exact bound
  | dispatch_ok allowed bound executed =>
    have hRaw := external_raw_from_checks model ids pres _ allowed
    obtain ⟨_, _, _, hCases⟩ :=
      dispatch_success_or_uncovered model states ids _ timers s hAdm bound _ _ allowed hRaw
    split at hCases
    · exact False.elim (by cases (hCases.1.symm.trans executed))
    · obtain ⟨b, hbOk, hbAdm, hbNow, _⟩ := hCases
      have hEq : b = _ := Except.ok.inj (hbOk.symm.trans executed)
      subst hEq
      refine ⟨hbAdm, ?_⟩
      rw [hbNow]
      exact bound
  | dispatch_rollback _ _ _ =>
    rw [BatchMachine.rollback_error]
    exact ⟨hAdm, Int.le_refl s.now⟩

theorem reachable_admitted
    (model : Model) (states ids : List Nat) (init : Snapshot)
    (hInit : Admitted model states ids init)
    (timers : TimerContracts model states ids)
    (pres : Each (fun p => FiringPreserves model p.1 p.2) (rawChecks model ids))
    {s : Snapshot} (hReach : Reachable model init s) :
    Admitted model states ids s := by
  induction hReach with
  | refl => exact hInit
  | step _ hStep ih =>
    exact (trace_step_preserves_admitted model states ids timers pres ih hStep).1

theorem reachable_invariants_hold
    (model : Model) (states ids : List Nat) (init : Snapshot)
    (hInit : Admitted model states ids init)
    (timers : TimerContracts model states ids)
    (pres : Each (fun p => FiringPreserves model p.1 p.2) (rawChecks model ids))
    {s : Snapshot} (hReach : Reachable model init s) :
    invariantsHold model s = true ∧ ∀ inv ∈ model.invariants, eval s zeroValues inv = true := by
  have hAdm := reachable_admitted model states ids init hInit timers pres hReach
  refine ⟨hAdm.valid, ?_⟩
  intro inv hMem
  exact List.all_eq_true.mp hAdm.valid inv hMem

theorem reachable_state_declared
    (model : Model) (states ids : List Nat) (init : Snapshot)
    (hInit : Admitted model states ids init)
    (timers : TimerContracts model states ids)
    (pres : Each (fun p => FiringPreserves model p.1 p.2) (rawChecks model ids))
    {s : Snapshot} (hReach : Reachable model init s) :
    s.state ∈ states :=
  (reachable_admitted model states ids init hInit timers pres hReach).state

theorem reachable_timers_well_formed
    (model : Model) (states ids : List Nat) (init : Snapshot)
    (hInit : Admitted model states ids init)
    (timers : TimerContracts model states ids)
    (pres : Each (fun p => FiringPreserves model p.1 p.2) (rawChecks model ids))
    {s : Snapshot} (hReach : Reachable model init s) :
    Declared ids s ∧ WellTimed s := by
  have hAdm := reachable_admitted model states ids init hInit timers pres hReach
  exact ⟨hAdm.timers, hAdm.timed⟩

theorem reachable_clock_monotone
    (model : Model) (states ids : List Nat) (init : Snapshot)
    (hInit : Admitted model states ids init)
    (timers : TimerContracts model states ids)
    (pres : Each (fun p => FiringPreserves model p.1 p.2) (rawChecks model ids))
    {s : Snapshot} (hReach : Reachable model init s) :
    init.now ≤ s.now := by
  induction hReach with
  | refl => exact Int.le_refl init.now
  | @step u v hReachU hStep ih =>
    have hAdmU := reachable_admitted model states ids init hInit timers pres hReachU
    have hLe := (trace_step_preserves_admitted model states ids timers pres hAdmU hStep).2
    exact Int.le_trans ih hLe

theorem reachable_dispatch_fault_free
    (model : Model) (states ids : List Nat) (init : Snapshot)
    (hInit : Admitted model states ids init)
    (timers : TimerContracts model states ids)
    (pres : Each (fun p => FiringPreserves model p.1 p.2) (rawChecks model ids))
    {s : Snapshot} (hReach : Reachable model init s) (limit : Int) (bound : s.now ≤ limit)
    (event : Nat) (fields : Values) (allowed : event ∈ model.externalEvents) :
    (∃ batch, BatchMachine.dispatch model s event fields limit = .ok batch ∧
      Admitted model states ids batch.after ∧ batch.after.now = limit ∧
      Preserved ids model batch) ∨
    (BatchMachine.dispatch model s event fields limit = .error .uncovered ∧
      BatchMachine.rollback s (BatchMachine.dispatch model s event fields limit) = s) := by
  have hAdm := reachable_admitted model states ids init hInit timers pres hReach
  have hRaw := external_raw_from_checks model ids pres event allowed
  obtain ⟨_, _, _, hCases⟩ :=
    dispatch_success_or_uncovered model states ids limit timers s hAdm bound event fields allowed hRaw
  split at hCases
  · exact Or.inr hCases
  · exact Or.inl hCases

theorem reachable_advance_total
    (model : Model) (states ids : List Nat) (init : Snapshot)
    (hInit : Admitted model states ids init)
    (timers : TimerContracts model states ids)
    (pres : Each (fun p => FiringPreserves model p.1 p.2) (rawChecks model ids))
    {s : Snapshot} (hReach : Reachable model init s) (limit : Int) (bound : s.now ≤ limit) :
    ∃ batch, BatchMachine.advance model s limit = .ok batch ∧
      Drained model states ids limit batch.after ∧
      Preserved ids model batch := by
  have hAdm := reachable_admitted model states ids init hInit timers pres hReach
  exact advance_total_with_timers model states ids limit timers s hAdm bound

end FormalSpecAgent.SafetyTheorems
