# Formal Checks (Formal-TCPIP)

## 1. 18-Module Formal-TCPIP Dual-Stack (`formal/stack/`)

[stack/framework.json](stack/framework.json) pins `Formal-Spec-Agent` commit
`1fbbc9264f397236a82a2b65e66890c6bcc36f6f` and Lean `4.35.0` across all 18
modules in `model/{arch,stack}/` (`65` states, `644` raw firings, `350` conflict groups).
In addition to the per-module timed proofs, [stack/verify_system_composition.py](stack/verify_system_composition.py) and
[stack/SystemCompositionCert.lean](stack/SystemCompositionCert.lean) verify static system wiring (`bytes_len`, `match_vars`, `backlog_var`, `on_miss`) and machine-check cross-module **DAG acyclicity**, **bounded cascade depth (`<= 17`)**, and **Lyapunov termination of the FIFO event bus** (`141` nodes, `188` edges, `max_fanout = 3`).

Furthermore, [stack/SafetyTheorems.lean](stack/SafetyTheorems.lean) + [stack/ModuleSafetyAudit.lean](stack/ModuleSafetyAudit.lean) lift every module's single-step contracts into **7 universal multi-step trace-safety theorems** (`reachable_admitted`, `reachable_invariants_hold`, `reachable_state_declared`, `reachable_timers_well_formed`, `reachable_clock_monotone`, `reachable_dispatch_fault_free`, `reachable_advance_total`) audited across all 18 modules (`126/126` theorem instances).

```sh
make stack-composition
make stack-formal FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-stack-out
```

[stack/check_stack.py](stack/check_stack.py) verifies framework commit cleanliness,
rejects any `sorry` or user `axiom` declarations, runs `formal_spec_agent lean-timed-check`
for each of the 18 modules, compiles and audits `ModuleSafetyAudit.lean` across all 18 bundles, and checks `SystemCompositionCert.lean`, enforcing that every theorem depends only on standard Lean axioms (`propext`, `Classical.choice`, `Quot.sound`).

## 2. Preserved v1 Single-Endpoint Proof (`formal/lean/`)

Use the v1 framework commit pinned by [framework.json](framework.json)
(`500a9a3daf779c48a1678744e32521bc1fd5f2aa`) and Lean `4.35.0`:

```sh
make formal FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-lean-proof
```

[lean/manifest.json](lean/manifest.json) (`fsa-lean-timed-proof-manifest-v2`) checks
all 119 modules (335 rule/timer pairings and 18 conflict groups), matching
[lean-result.json](lean-result.json) and [proof-evidence.tar.gz](proof-evidence.tar.gz).

Next: [generated C](../code/README.md).
