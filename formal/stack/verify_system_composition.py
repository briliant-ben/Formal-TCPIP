#!/usr/bin/env python3
"""Static cross-module composition & DAG termination verifier for model/tcpip-stack-system.json."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SYSTEM_JSON = ROOT / "model" / "tcpip-stack-system.json"
DEFAULT_CERT_LEAN = Path(__file__).resolve().with_name("SystemCompositionCert.lean")


def _collect_emits(node: Any) -> set[str]:
    emits: set[str] = set()
    if isinstance(node, dict):
        emit_obj = node.get("emit")
        if isinstance(emit_obj, dict) and isinstance(emit_obj.get("message"), str):
            emits.add(emit_obj["message"])
        for val in node.values():
            emits |= _collect_emits(val)
    elif isinstance(node, list):
        for item in node:
            emits |= _collect_emits(item)
    return emits


def _iter_timers(mod: dict[str, Any]) -> list[tuple[str, Any]]:
    timers = mod.get("timers", {})
    if isinstance(timers, dict):
        return list(timers.items())
    if isinstance(timers, list):
        out: list[tuple[str, Any]] = []
        for t in timers:
            if isinstance(t, dict):
                out.append((str(t.get("name") or t.get("id") or len(out)), t))
        return out
    return []


def _compute_composition(system_path: Path = SYSTEM_JSON) -> tuple[dict[str, Any], dict[str, Any]]:
    errors: list[str] = []
    sys_cfg = json.loads(system_path.read_text(encoding="utf-8"))
    model_dir = system_path.parent

    bus_queue_cap = int(sys_cfg.get("bus_queue_cap", 0))
    bus_pool_bytes = int(sys_cfg.get("bus_pool_bytes", 0))
    if bus_queue_cap <= 0:
        errors.append("bus_queue_cap must be > 0")
    if bus_pool_bytes <= 0:
        errors.append("bus_pool_bytes must be > 0")

    raw_modules = sys_cfg.get("modules", {})
    mods: dict[str, dict[str, Any]] = {}
    for mname, mcfg in raw_modules.items():
        mpath = model_dir / mcfg["model"]
        if not mpath.is_file():
            errors.append(f"module {mname}: missing model file {mpath}")
            continue
        mod = json.loads(mpath.read_text(encoding="utf-8"))
        mods[mname] = mod

        cap = int(mcfg.get("capacity", 0))
        if cap <= 0:
            errors.append(f"module {mname}: invalid capacity {cap}")
        states = list(mod.get("states", []))
        free_state = mcfg.get("free_state")
        if cap > 1 and free_state not in states:
            errors.append(f"module {mname}: capacity={cap} > 1 requires valid free_state, got {free_state!r}")
        if free_state is not None and free_state not in states:
            errors.append(f"module {mname}: unknown free_state {free_state!r}")

        byte_cap = int(mcfg.get("byte_cap", 0))
        variables = mod.get("variables", {})
        byte_vars = {vn: vd for vn, vd in variables.items() if vd.get("type") == "bytes"}
        bvc = mcfg.get("byte_var_caps")
        if bvc is not None:
            if not isinstance(bvc, dict):
                errors.append(f"module {mname}: byte_var_caps must be an object")
            else:
                for vn in byte_vars:
                    if vn not in bvc:
                        errors.append(f"module {mname}: byte variable {vn!r} missing from byte_var_caps")
                for vn, vcap in bvc.items():
                    if vn not in byte_vars:
                        errors.append(f"module {mname}: byte_var_caps key {vn!r} is not a bytes variable")
                        continue
                    vcap_i = int(vcap)
                    init_val = byte_vars[vn].get("initial", [])
                    init_len = len(init_val) if isinstance(init_val, (list, str)) else 0
                    if vcap_i < init_len or vcap_i > byte_cap:
                        errors.append(
                            f"module {mname}: byte_var_caps[{vn}]={vcap_i} outside [{init_len}, {byte_cap}]"
                        )

    # Architecture hooks
    hooks = sys_cfg.get("architecture_hooks", {})
    port_mod = hooks.get("port")
    actor_mod = hooks.get("actor")
    if port_mod not in mods:
        errors.append(f"architecture_hooks.port unknown module: {port_mod!r}")
    else:
        for hk in ("port_start_ev", "port_stop_ev"):
            ev_name = hooks.get(hk)
            if ev_name not in mods[port_mod].get("events", {}):
                errors.append(f"architecture_hooks.{hk}={ev_name!r} missing from {port_mod}.events")
    if actor_mod not in mods:
        errors.append(f"architecture_hooks.actor unknown module: {actor_mod!r}")
    else:
        for hk in (
            "actor_start_ev",
            "actor_stop_ev",
            "actor_post_rx_ev",
            "actor_post_api_ev",
            "actor_dispatch_ev",
            "actor_complete_ev",
        ):
            ev_name = hooks.get(hk)
            if ev_name not in mods[actor_mod].get("events", {}):
                errors.append(f"architecture_hooks.{hk}={ev_name!r} missing from {actor_mod}.events")

    host_outputs = set(sys_cfg.get("host_outputs", []))
    routes = sys_cfg.get("routes", {})

    # Verify complete routing coverage + construct fine-grained DAG
    adj: dict[str, set[str]] = {}
    emitted_messages: set[tuple[str, str]] = set()
    for mname, mod in mods.items():
        for tr in mod.get("transitions", []):
            ev = tr["event"]
            src_node = f"ev:{mname}.{ev}"
            for msg in _collect_emits(tr.get("actions", [])):
                emitted_messages.add((mname, msg))
                adj.setdefault(src_node, set()).add(f"msg:{mname}.{msg}")
                route_key = f"{mname}.{msg}"
                if route_key not in routes:
                    errors.append(f"missing route for emitted transition message {route_key}")
        for tname, tdef in _iter_timers(mod):
            src_node = f"tm:{mname}.{tname}"
            for msg in _collect_emits(tdef):
                emitted_messages.add((mname, msg))
                adj.setdefault(src_node, set()).add(f"msg:{mname}.{msg}")
                route_key = f"{mname}.{msg}"
                if route_key not in routes:
                    errors.append(f"missing route for emitted timer message {route_key}")

    def _validate_target_attempt(src_key: str, sfields: dict[str, str], attempt: dict[str, Any]) -> None:
        tname = attempt.get("target")
        ev_name = attempt.get("event")
        if tname not in mods:
            errors.append(f"route {src_key}: unknown target module {tname!r}")
            return
        tmod = mods[tname]
        tev = tmod.get("events", {}).get(ev_name)
        if tev is None:
            errors.append(f"route {src_key}: unknown target event {tname}.{ev_name}")
            return

        for st in attempt.get("in_states", []):
            if st not in tmod.get("states", []):
                errors.append(f"route {src_key}: unknown in_states entry {st!r} in {tname}")

        efields = tev.get("fields", {})
        args = attempt.get("args", [])
        if len(args) != len(efields):
            errors.append(
                f"route {src_key} -> {tname}.{ev_name}: arg arity {len(args)} != event fields {len(efields)}"
            )
        else:
            for arg, (ef_name, ef_type) in zip(args, efields.items()):
                if set(arg.keys()) == {"int"}:
                    if ef_type != "int" or isinstance(arg["int"], bool) or not isinstance(arg["int"], int):
                        errors.append(f"route {src_key}: literal int arg {ef_name} incompatible with {ef_type}")
                    continue
                if set(arg.keys()) == {"bool"}:
                    if ef_type != "bool" or not isinstance(arg["bool"], bool):
                        errors.append(f"route {src_key}: literal bool arg {ef_name} incompatible with {ef_type}")
                    continue
                sf = arg.get("from_field")
                if sf not in sfields:
                    errors.append(f"route {src_key}: arg {ef_name} references missing field {sf!r}")
                elif sfields[sf] != ef_type:
                    errors.append(
                        f"route {src_key}: arg field {sf} ({sfields[sf]}) != {tname}.{ev_name}.{ef_name} ({ef_type})"
                    )

        for wf in attempt.get("when_field_eq", []):
            wf_field = wf.get("field")
            if wf_field not in sfields:
                errors.append(f"route {src_key}: when_field_eq field {wf_field!r} missing from {src_key}")
            elif "bytes_len" in wf:
                if sfields[wf_field] != "bytes":
                    errors.append(f"route {src_key}: when_field_eq bytes_len requires bytes field {wf_field} ({sfields[wf_field]})")
                elif isinstance(wf["bytes_len"], bool) or not isinstance(wf["bytes_len"], int) or wf["bytes_len"] < 0:
                    errors.append(f"route {src_key}: invalid bytes_len on {wf_field}: {wf['bytes_len']!r}")

        tvars = tmod.get("variables", {})
        for mv in attempt.get("match_vars", []):
            vn = mv.get("var")
            if vn not in tvars:
                errors.append(f"route {src_key}: match_var {vn!r} missing from {tname}.variables")
                continue
            if "from_field" not in mv:
                vt = tvars[vn].get("type")
                if "int" in mv:
                    if vt != "int" or isinstance(mv["int"], bool) or not isinstance(mv["int"], int):
                        errors.append(f"route {src_key}: const int match_var {vn} incompatible with {vt}")
                elif "bool" in mv:
                    if vt != "bool" or not isinstance(mv["bool"], bool):
                        errors.append(f"route {src_key}: const bool match_var {vn} incompatible with {vt}")
                else:
                    errors.append(f"route {src_key}: match_var {vn} missing from_field or int/bool")
                continue
            sf = mv.get("from_field")
            if sf not in sfields:
                errors.append(f"route {src_key}: match_var {vn} references missing field {sf!r}")
                continue
            if tvars[vn].get("type") != sfields[sf]:
                errors.append(
                    f"route {src_key}: match_var {vn} type {tvars[vn].get('type')} != {sf} type {sfields[sf]}"
                )

        bk_var = attempt.get("backlog_var")
        if bk_var is not None:
            if bk_var not in tvars or tvars[bk_var].get("type") != "int":
                errors.append(f"route {src_key}: backlog_var {bk_var!r} missing or non-int in {tname}")
            pv = attempt.get("parent_slot_var")
            if not pv or pv not in tvars:
                errors.append(f"route {src_key}: backlog_var requires valid parent_slot_var in {tname}")
            bk_states = attempt.get("backlog_states", [])
            if not bk_states:
                errors.append(f"route {src_key}: backlog_var requires non-empty backlog_states")
            for bst in bk_states:
                if bst not in tmod.get("states", []):
                    errors.append(f"route {src_key}: unknown backlog_states entry {bst!r} in {tname}")

        adj.setdefault(f"msg:{src_key}", set()).add(f"ev:{tname}.{ev_name}")

    route_rule_count = 0
    for route_key, raw_rule in routes.items():
        if "." not in route_key:
            errors.append(f"invalid route key {route_key!r}")
            continue
        sm, smsg = route_key.split(".", 1)
        if sm not in mods:
            errors.append(f"route {route_key}: unknown source module {sm!r}")
            continue
        msg_def = mods[sm].get("messages", {}).get(smsg)
        if msg_def is None:
            errors.append(f"route {route_key}: unknown source message {smsg!r}")
            continue
        sfields = msg_def.get("fields", {})
        rules = raw_rule if isinstance(raw_rule, list) else [raw_rule]
        for rule in rules:
            route_rule_count += 1
            kind = rule.get("kind")
            if kind == "host_out":
                out_id = rule.get("out_id")
                if out_id not in host_outputs:
                    errors.append(f"route {route_key}: host_out {out_id!r} missing from host_outputs")
            elif kind in ("singleton", "upsert", "match"):
                _validate_target_attempt(route_key, sfields, rule)
            elif kind == "lookup_chain":
                attempts = rule.get("attempts", [])
                if not attempts:
                    errors.append(f"route {route_key}: lookup_chain has empty attempts")
                for attempt in attempts:
                    _validate_target_attempt(route_key, sfields, attempt)
                on_miss = rule.get("on_miss")
                if on_miss is not None:
                    _validate_target_attempt(route_key, sfields, on_miss)
            else:
                errors.append(f"route {route_key}: unsupported kind {kind!r}")

    # Entrypoint signature checks
    entrypoints = sys_cfg.get("entrypoints", [])
    for ep in entrypoints:
        tname = ep.get("target")
        ev_name = ep.get("event")
        if tname not in mods:
            errors.append(f"entrypoint {ep.get('name')}: unknown module {tname!r}")
            continue
        tev = mods[tname].get("events", {}).get(ev_name)
        if tev is None:
            errors.append(f"entrypoint {ep.get('name')}: unknown event {tname}.{ev_name}")
            continue
        efields = tev.get("fields", {})
        params = ep.get("params", [])
        if len(params) != len(efields):
            errors.append(f"entrypoint {ep.get('name')}: param count {len(params)} != {len(efields)}")
            continue
        for p, (fn, ft) in zip(params, efields.items()):
            if p.get("name") != fn or p.get("type") != ft:
                errors.append(
                    f"entrypoint {ep.get('name')}: param {p} != expected ({fn}: {ft})"
                )

    # DAG cycle detection and longest-path computation
    all_nodes = set(adj.keys())
    for dsts in adj.values():
        all_nodes |= dsts
    edge_count = sum(len(dsts) for dsts in adj.values())

    color: dict[str, int] = {}
    cycles: list[list[str]] = []

    def dfs(u: str, path: list[str]) -> None:
        color[u] = 1
        for v in sorted(adj.get(u, ())):
            st = color.get(v, 0)
            if st == 1:
                cycles.append(path[path.index(v) :] + [v])
            elif st == 0:
                dfs(v, path + [v])
        color[u] = 2

    for node in sorted(all_nodes):
        if color.get(node, 0) == 0:
            dfs(node, [node])

    if cycles:
        errors.append(f"non-acyclic route graph cycles detected: {cycles}")

    longest: dict[str, int] = {}
    def _depth(u: str) -> int:
        if u in longest:
            return longest[u]
        dsts = adj.get(u, ())
        d = 0 if not dsts else 1 + max(_depth(v) for v in dsts)
        longest[u] = d
        return d

    max_path_length = 0
    if not cycles:
        for node in sorted(all_nodes):
            max_path_length = max(max_path_length, _depth(node))

    max_fanout = 1
    for mname, mod in mods.items():
        for tr in mod.get("transitions", []):
            emitted_in_rule = len(_collect_emits(tr.get("actions", [])))
            # Count distinct emitted action nodes (conservatively allow action-list emit count too)
            action_emits = sum(
                1 for act in tr.get("actions", [])
                if isinstance(act, dict) and "emit" in act
            )
            max_fanout = max(max_fanout, emitted_in_rule, action_emits)
        for _tname, tdef in _iter_timers(mod):
            max_fanout = max(max_fanout, len(_collect_emits(tdef)))

    sorted_nodes = sorted(all_nodes)
    node_ids = {name: idx for idx, name in enumerate(sorted_nodes)}
    sorted_edges = sorted(
        (node_ids[u], node_ids[v])
        for u, dsts in adj.items()
        for v in dsts
    )
    ranks = [_depth(u) if not cycles else 0 for u in sorted_nodes]
    sys_sha = hashlib.sha256(system_path.read_bytes()).hexdigest()

    lean_cert_synced: bool | None = None
    if not cycles and DEFAULT_CERT_LEAN.is_file():
        expected_lean = render_composition_cert(
            sys_sha=sys_sha,
            node_count=len(sorted_nodes),
            edge_count=edge_count,
            max_rank=max_path_length,
            max_fanout=max_fanout,
            edges=sorted_edges,
            ranks=ranks,
        )
        actual_lean = DEFAULT_CERT_LEAN.read_text(encoding="utf-8")
        lean_cert_synced = (actual_lean == expected_lean)
        if not lean_cert_synced:
            errors.append(
                f"{DEFAULT_CERT_LEAN} is out of sync with {system_path}; "
                f"re-run with --emit-lean {DEFAULT_CERT_LEAN}"
            )

    report = {
        "schema": "tcpip-stack-composition-v1",
        "status": "pass" if not errors else "fail",
        "system_name": sys_cfg.get("system_name"),
        "system_json_sha256": sys_sha,
        "modules": len(mods),
        "routes": len(routes),
        "route_rules": route_rule_count,
        "emitted_messages": len(emitted_messages),
        "entrypoints": len(entrypoints),
        "bus_queue_cap": bus_queue_cap,
        "bus_pool_bytes": bus_pool_bytes,
        "dag_nodes": len(all_nodes),
        "dag_edges": edge_count,
        "max_path_length": max_path_length,
        "max_fanout": max_fanout,
        "lean_cert_synced": lean_cert_synced,
        "cycles": cycles,
        "errors": errors,
    }
    return report, {
        "nodes": sorted_nodes,
        "edges": sorted_edges,
        "ranks": ranks,
    }


def _verify_composition_with_graph(system_path: Path = SYSTEM_JSON) -> tuple[dict[str, Any], dict[str, Any]]:
    return _compute_composition(system_path)


def verify_composition(system_path: Path = SYSTEM_JSON) -> dict[str, Any]:
    report, _ = _compute_composition(system_path)
    return report


def render_composition_cert(
    *,
    sys_sha: str,
    node_count: int,
    edge_count: int,
    max_rank: int,
    max_fanout: int,
    edges: list[tuple[int, int]],
    ranks: list[int],
) -> str:
    edge_lines: list[str] = []
    for i in range(0, len(edges), 8):
        chunk = ", ".join(f"({u}, {v})" for u, v in edges[i : i + 8])
        edge_lines.append(f"  {chunk}")
    edges_body = ",\n".join(edge_lines)

    rank_arms = "\n".join(f"  | {idx} => {rk}" for idx, rk in enumerate(ranks))

    return f'''/- Auto-generated & machine-checked cross-module FIFO event-bus composition certificate.
   Source SHA-256: {sys_sha}
-/
namespace SystemCompositionCert

set_option maxRecDepth 16384

def systemJsonSha256 : String := "{sys_sha}"
def nodeCount : Nat := {node_count}
def edgeCount : Nat := {edge_count}
def maxRank : Nat := {max_rank}
def maxFanout : Nat := {max_fanout}

def edges : List (Nat × Nat) := [
{edges_body}
]

def rankOf : Nat → Nat
{rank_arms}
  | _ => 0

inductive NonEmptyPath (E : List (Nat × Nat)) : Nat → Nat → Nat → Prop where
  | single {{u v : Nat}} : (u, v) ∈ E → NonEmptyPath E u v 1
  | cons {{u w v n : Nat}} : (u, w) ∈ E → NonEmptyPath E w v n → NonEmptyPath E u v (n + 1)

theorem path_rank_bound (E : List (Nat × Nat)) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1)
    {{u v n : Nat}} (hPath : NonEmptyPath E u v n) :
    rank v + n ≤ rank u := by
  induction hPath with
  | single hMem => exact hStrict _ hMem
  | cons hMem _ ih =>
    have hEdge := hStrict _ hMem
    dsimp only at hEdge
    omega

theorem acyclic_of_strict_rank (E : List (Nat × Nat)) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1) :
    ∀ u n, ¬ NonEmptyPath E u u n := by
  intro u n hCycle
  have hBound := path_rank_bound E rank hStrict hCycle
  cases hCycle with
  | single _ => omega
  | cons _ _ => omega

theorem path_len_le_maxRank (E : List (Nat × Nat)) (rank : Nat → Nat) (maxR : Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1)
    (hTop : ∀ w, rank w ≤ maxR)
    {{u v n : Nat}} (hPath : NonEmptyPath E u v n) :
    n ≤ maxR := by
  have hBound := path_rank_bound E rank hStrict hPath
  have hU := hTop u
  omega

def weight (B r : Nat) : Nat := (B + 1) ^ r

def busPotential (B : Nat) (rank : Nat → Nat) : List Nat → Nat
  | [] => 0
  | u :: rest => weight B (rank u) + busPotential B rank rest

theorem busPotential_append (B : Nat) (rank : Nat → Nat) (xs ys : List Nat) :
    busPotential B rank (xs ++ ys) = busPotential B rank xs + busPotential B rank ys := by
  induction xs with
  | nil => simp [busPotential]
  | cons x xs ih => simp [busPotential, ih, Nat.add_assoc]

theorem busPotential_children_le (B : Nat) (rank : Nat → Nat) (r : Nat) (children : List Nat)
    (hKids : ∀ v ∈ children, rank v < r) :
    busPotential B rank children ≤ children.length * (B + 1) ^ (r - 1) := by
  induction children with
  | nil => simp [busPotential]
  | cons c cs ih =>
    have hc : rank c < r := hKids c (by simp)
    have hPow : (B + 1) ^ rank c ≤ (B + 1) ^ (r - 1) :=
      Nat.pow_le_pow_right (Nat.succ_pos B) (by omega)
    have hRest := ih (fun v hv => hKids v (by simp [hv]))
    simp only [busPotential, weight, List.length_cons]
    have hMul : (cs.length + 1) * (B + 1) ^ (r - 1) =
        (B + 1) ^ (r - 1) + cs.length * (B + 1) ^ (r - 1) := by
      rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
    omega

theorem busPotential_children_lt (B : Nat) (rank : Nat → Nat) (r : Nat) (children : List Nat)
    (hLen : children.length ≤ B)
    (hKids : ∀ v ∈ children, rank v < r) :
    busPotential B rank children < weight B r := by
  cases children with
  | nil =>
    simp [busPotential, weight]
    exact Nat.pow_pos (Nat.succ_pos B)
  | cons c cs =>
    have hc : rank c < r := hKids c (by simp)
    have hSub : r = (r - 1) + 1 := by omega
    have hLe := busPotential_children_le B rank r (c :: cs) hKids
    have hBasePos : 1 ≤ (B + 1) ^ (r - 1) := Nat.pow_pos (Nat.succ_pos B)
    have hLenLt : (c :: cs).length ≤ B := hLen
    have hProd : (c :: cs).length * (B + 1) ^ (r - 1) ≤ B * (B + 1) ^ (r - 1) :=
      Nat.mul_le_mul_right _ hLenLt
    have hStep : B * (B + 1) ^ (r - 1) < (B + 1) * (B + 1) ^ (r - 1) := by
      rw [Nat.add_mul, Nat.one_mul]
      omega
    have hWeight : (B + 1) * (B + 1) ^ (r - 1) = weight B r := by
      calc
        (B + 1) * (B + 1) ^ (r - 1) = (B + 1) ^ (r - 1) * (B + 1) := Nat.mul_comm _ _
        _ = (B + 1) ^ ((r - 1) + 1) := rfl
        _ = weight B r := by rw [← hSub]; rfl
    omega

inductive BusStep (E : List (Nat × Nat)) (B : Nat) : List Nat → List Nat → Prop where
  | pop {{u : Nat}} {{rest children : List Nat}} :
      children.length ≤ B →
      (∀ v ∈ children, (u, v) ∈ E) →
      BusStep E B (u :: rest) (rest ++ children)

theorem bus_step_potential_lt (E : List (Nat × Nat)) (B : Nat) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1)
    {{q q' : List Nat}} (hStep : BusStep E B q q') :
    busPotential B rank q' < busPotential B rank q := by
  cases hStep with
  | @pop u rest children hLen hEdges =>
    rw [busPotential_append]
    simp only [busPotential]
    have hKids : ∀ v ∈ children, rank v < rank u := fun v hv => hStrict (u, v) (hEdges v hv)
    have hLt := busPotential_children_lt B rank (rank u) children hLen hKids
    omega

inductive BusDrains (E : List (Nat × Nat)) (B : Nat) : List Nat → Prop where
  | empty : BusDrains E B []
  | step {{u : Nat}} {{rest : List Nat}} :
      (∀ q', BusStep E B (u :: rest) q' → BusDrains E B q') →
      BusDrains E B (u :: rest)

theorem bus_drain_terminates (E : List (Nat × Nat)) (B : Nat) (rank : Nat → Nat)
    (hStrict : ∀ e ∈ E, rank e.2 < rank e.1) (q0 : List Nat) :
    BusDrains E B q0 := by
  have hGen : ∀ k q, busPotential B rank q = k → BusDrains E B q := by
    intro k
    induction k using Nat.strongRecOn with
    | ind k ih =>
      intro q hEq
      cases q with
      | nil => exact BusDrains.empty
      | cons u rest =>
        apply BusDrains.step
        intro q' hStep
        have hLt := bus_step_potential_lt E B rank hStrict hStep
        exact ih (busPotential B rank q') (by omega) q' rfl
  exact hGen (busPotential B rank q0) q0 rfl

theorem tcpip_edges_strict_rank :
    edges.all (fun e => decide (rankOf e.2 < rankOf e.1)) = true := by
  decide +kernel

theorem tcpip_ranks_bounded :
    (List.range nodeCount).all (fun u => decide (rankOf u ≤ maxRank)) = true := by
  decide +kernel

theorem tcpip_strict_rank_prop : ∀ e ∈ edges, rankOf e.2 < rankOf e.1 := by
  intro e hMem
  exact of_decide_eq_true (List.all_eq_true.mp tcpip_edges_strict_rank e hMem)

theorem tcpip_bus_acyclic : ∀ u n, ¬ NonEmptyPath edges u u n :=
  acyclic_of_strict_rank edges rankOf tcpip_strict_rank_prop

theorem tcpip_bus_cascade_depth_bounded :
    ∀ u v n, u < nodeCount → NonEmptyPath edges u v n → n ≤ maxRank := by
  intro u v n _ hPath
  have hBound := path_rank_bound edges rankOf tcpip_strict_rank_prop hPath
  have hNodes : rankOf u ≤ maxRank := by
    have huMem : u ∈ List.range nodeCount := List.mem_range.mpr ‹u < nodeCount›
    exact of_decide_eq_true (List.all_eq_true.mp tcpip_ranks_bounded u huMem)
  omega

theorem tcpip_fifo_bus_terminates (q0 : List Nat) :
    BusDrains edges maxFanout q0 :=
  bus_drain_terminates edges maxFanout rankOf tcpip_strict_rank_prop q0

end SystemCompositionCert

#print axioms SystemCompositionCert.tcpip_bus_acyclic
#print axioms SystemCompositionCert.tcpip_bus_cascade_depth_bounded
#print axioms SystemCompositionCert.tcpip_fifo_bus_terminates
'''


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Formal-TCPIP system composition and DAG termination.")
    parser.add_argument("--system", default=str(SYSTEM_JSON), help="Path to tcpip-stack-system.json")
    parser.add_argument("--out", default=None, help="Optional JSON output path")
    parser.add_argument("--emit-lean", default=None, help="Write SystemCompositionCert.lean to this path")
    args = parser.parse_args()

    system_path = Path(args.system)
    report, graph = _verify_composition_with_graph(system_path)
    if args.emit_lean:
        if report["cycles"]:
            raise ValueError(f"Cannot emit Lean certificate for cyclic graph: {report['cycles']}")
        lean_src = render_composition_cert(
            sys_sha=report["system_json_sha256"],
            node_count=report["dag_nodes"],
            edge_count=report["dag_edges"],
            max_rank=report["max_path_length"],
            max_fanout=report["max_fanout"],
            edges=graph["edges"],
            ranks=graph["ranks"],
        )
        emit_path = Path(args.emit_lean)
        emit_path.write_text(lean_src, encoding="utf-8")
        report = verify_composition(system_path)

    encoded = json.dumps(report, indent=2)
    print(encoded)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(encoded + "\n", encoding="utf-8")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
