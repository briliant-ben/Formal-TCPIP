# Formal checks

## 1. 11-Module Generated Stack (`formal/stack/`)

[stack/framework.json](stack/framework.json) pins `Formal-Spec-Agent` commit
`f8a61a860a019999d87e857dc6efa05fce8d93b0` and Lean `4.35.0` across all 11
modules in `model/{arch,stack}/` (`263` raw firings, `157` conflict groups).
In addition to the per-module Lean proofs, [stack/verify_system_composition.py](stack/verify_system_composition.py) statically validates system routes, field types, `byte_var_caps`, optional profile toggles, `architecture_hooks`, entrypoints, and strict event-message DAG acyclicity (`60` nodes, `70` edges, max path depth `11`, `0` cycles).

```sh
make stack-composition
make stack-formal FRAMEWORK=../Formal-Spec-Agent LEAN=/path/to/lean OUT=/tmp/tcpip-stack-out
```

[stack/check_stack.py](stack/check_stack.py) verifies framework commit cleanliness,
rejects any `sorry` or user `axiom` declarations, runs `formal_spec_agent lean-timed-check`
for each module against its `manifest.json` (`fsa-lean-timed-proof-manifest-v1`),
and audits `lean_timed_check.inspect` to confirm `status == checked_timed_dispatch_contract`
using only standard Lean axioms (`propext`, `Classical.choice`, `Quot.sound`).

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
