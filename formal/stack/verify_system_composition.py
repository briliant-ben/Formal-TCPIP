#!/usr/bin/env python3
"""Static cross-module composition & DAG termination verifier for model/tcpip-stack-system.json."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SYSTEM_JSON = ROOT / "model" / "tcpip-stack-system.json"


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


def verify_composition(system_path: Path = SYSTEM_JSON) -> dict[str, Any]:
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
    max_path_length = 0
    if not cycles:
        def depth(u: str) -> int:
            if u in longest:
                return longest[u]
            dsts = adj.get(u, ())
            d = 0 if not dsts else 1 + max(depth(v) for v in dsts)
            longest[u] = d
            return d

        for node in sorted(all_nodes):
            max_path_length = max(max_path_length, depth(node))

    report = {
        "schema": "tcpip-stack-composition-v1",
        "status": "pass" if not errors else "fail",
        "system_name": sys_cfg.get("system_name"),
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
        "cycles": cycles,
        "errors": errors,
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify TCPIP-Model system composition and DAG termination.")
    parser.add_argument("--system", default=str(SYSTEM_JSON), help="Path to tcpip-stack-system.json")
    parser.add_argument("--out", default=None, help="Optional JSON output path")
    args = parser.parse_args()

    report = verify_composition(Path(args.system))
    encoded = json.dumps(report, indent=2)
    print(encoded)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(encoded + "\n", encoding="utf-8")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
