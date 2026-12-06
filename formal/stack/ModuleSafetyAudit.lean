import TimedAudit
import SafetyTheorems

namespace ModuleSafetyAudit

open Approved
open FormalSpecAgent.TypedIR FormalSpecAgent.TypedMachine FormalSpecAgent.BatchMachine
open FormalSpecAgent.BatchTotality FormalSpecAgent.TimedObligations FormalSpecAgent.BatchPreservation
open FormalSpecAgent.SafetyTheorems FormalSpecAgent

theorem reachable_admitted {s : Snapshot}
    (hReach : Reachable model Approved.initial s) :
    Admitted model declaredStates declaredTimers s :=
  SafetyTheorems.reachable_admitted model declaredStates declaredTimers Approved.initial
    TimedAudit.initial TimedAudit.timers TimedAudit.preservation hReach

theorem reachable_invariants_hold {s : Snapshot}
    (hReach : Reachable model Approved.initial s) :
    invariantsHold model s = true ∧ ∀ inv ∈ model.invariants, eval s zeroValues inv = true :=
  SafetyTheorems.reachable_invariants_hold model declaredStates declaredTimers Approved.initial
    TimedAudit.initial TimedAudit.timers TimedAudit.preservation hReach

theorem reachable_state_declared {s : Snapshot}
    (hReach : Reachable model Approved.initial s) :
    s.state ∈ declaredStates :=
  SafetyTheorems.reachable_state_declared model declaredStates declaredTimers Approved.initial
    TimedAudit.initial TimedAudit.timers TimedAudit.preservation hReach

theorem reachable_timers_well_formed {s : Snapshot}
    (hReach : Reachable model Approved.initial s) :
    TimerDomain.Declared declaredTimers s ∧ TimerRank.WellTimed s :=
  SafetyTheorems.reachable_timers_well_formed model declaredStates declaredTimers Approved.initial
    TimedAudit.initial TimedAudit.timers TimedAudit.preservation hReach

theorem reachable_clock_monotone {s : Snapshot}
    (hReach : Reachable model Approved.initial s) :
    Approved.initial.now ≤ s.now :=
  SafetyTheorems.reachable_clock_monotone model declaredStates declaredTimers Approved.initial
    TimedAudit.initial TimedAudit.timers TimedAudit.preservation hReach

theorem reachable_dispatch_fault_free {s : Snapshot}
    (hReach : Reachable model Approved.initial s)
    (limit : Int) (bound : s.now ≤ limit)
    (event : Nat) (fields : Values) (allowed : event ∈ model.externalEvents) :
    (∃ batch, BatchMachine.dispatch model s event fields limit = .ok batch ∧
      Admitted model declaredStates declaredTimers batch.after ∧ batch.after.now = limit ∧
      Preserved declaredTimers model batch) ∨
    (BatchMachine.dispatch model s event fields limit = .error .uncovered ∧
      BatchMachine.rollback s (BatchMachine.dispatch model s event fields limit) = s) :=
  SafetyTheorems.reachable_dispatch_fault_free model declaredStates declaredTimers Approved.initial
    TimedAudit.initial TimedAudit.timers TimedAudit.preservation hReach limit bound event fields allowed

theorem reachable_advance_total {s : Snapshot}
    (hReach : Reachable model Approved.initial s)
    (limit : Int) (bound : s.now ≤ limit) :
    ∃ batch, BatchMachine.advance model s limit = .ok batch ∧
      Drained model declaredStates declaredTimers limit batch.after ∧
      Preserved declaredTimers model batch :=
  SafetyTheorems.reachable_advance_total model declaredStates declaredTimers Approved.initial
    TimedAudit.initial TimedAudit.timers TimedAudit.preservation hReach limit bound

end ModuleSafetyAudit

#print axioms ModuleSafetyAudit.reachable_admitted
#print axioms ModuleSafetyAudit.reachable_invariants_hold
#print axioms ModuleSafetyAudit.reachable_state_declared
#print axioms ModuleSafetyAudit.reachable_timers_well_formed
#print axioms ModuleSafetyAudit.reachable_clock_monotone
#print axioms ModuleSafetyAudit.reachable_dispatch_fault_free
#print axioms ModuleSafetyAudit.reachable_advance_total
