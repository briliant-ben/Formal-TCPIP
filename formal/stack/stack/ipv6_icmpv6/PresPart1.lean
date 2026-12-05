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

theorem pres_c0 : chunkOk 0 25 = true := by decide +kernel
theorem pres_c1 : chunkOk 25 25 = true := by decide +kernel

end PresPart1
