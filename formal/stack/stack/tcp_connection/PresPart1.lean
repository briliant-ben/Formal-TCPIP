import Approved
import StackCert

set_option maxRecDepth 16384
set_option maxHeartbeats 1200000

namespace PresPart1
open Approved FormalSpecAgent TypedIR TypedMachine TimedObligations StackCert

def checkItem (p : Rule × Option Nat) : Bool :=
  certRule model p.1 p.2

def chunkOk (lo n : Nat) : Bool :=
  ((rawChecks model declaredTimers).drop lo |>.take n).all checkItem

theorem pres_c0 : chunkOk 0 30 = true := by decide +kernel
theorem pres_c1 : chunkOk 30 30 = true := by decide +kernel
theorem pres_c2 : chunkOk 60 30 = true := by decide +kernel
theorem pres_c3 : chunkOk 90 30 = true := by decide +kernel

end PresPart1
