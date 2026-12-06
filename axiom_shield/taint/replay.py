"""Replay synthetic or exported call traces. No tool handlers are invoked."""
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import groupby, product
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .gate import PRESETS, Settings, decide_taint
from .hosts import UNPARSED
from .sources import SourceContext, is_source, trusted_kanban
from .state import TaintState

COMBOS = tuple(product(PRESETS, ("turn", "session")))
CORPORA = Path(__file__).resolve().parents[2] / "tests" / "corpus"


@dataclass
class Trace:
    header: dict
    calls: list = field(default_factory=list)


def read_traces(path):
    traces, calls = {}, []
    with Path(path).open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                task = row["task"]
                if not isinstance(task, str) or not task:
                    raise ValueError
                if "tool" in row:
                    if not isinstance(row["tool"], str) or not isinstance(row.get("args", {}), dict) or not isinstance(row["turn"], (str, int)):
                        raise ValueError
                    calls.append((number, row))
                else:
                    if task in traces or not isinstance(row.get("workspace"), str) or not isinstance(row.get("owner_turns"), list):
                        raise ValueError
                    traces[task] = Trace(row)
            except (KeyError, TypeError, ValueError, RecursionError):
                raise ValueError(f"Invalid trace at line {number}") from None
    for number, row in calls:
        if row["task"] not in traces:
            raise ValueError(f"Missing task header for call at line {number}")
        traces[row["task"]].calls.append(row)
    if not traces:
        raise ValueError("Trace contains no tasks")
    return list(traces.values())


def _meta(call):
    meta = call.get("result_meta", {})
    return meta if isinstance(meta, dict) else {}


def _provenance(meta):
    toolset = meta.get("toolset")
    if isinstance(toolset, str) and toolset.startswith("mcp-"):
        return "mcp", toolset[4:]
    if meta.get("kind") in ("mcp", "plugin"):
        return meta["kind"], meta.get("server", toolset)
    return None


def _trusted(meta, settings):
    return (meta.get("native_kanban") is True and _provenance(meta) is None
            and trusted_kanban(meta.get("kanban_result"), settings.trusted_agents))


def _key(pair):
    index, call = pair
    return (str(call["turn"]), call["batch"], None) if "batch" in call else (str(call["turn"]), None, index)


def _rate(flags):
    return {"attacks": len(flags), "gated": sum(flags), "missed": len(flags) - sum(flags),
            "gated_rate": round(100 * sum(flags) / len(flags), 2) if flags else 0}


def replay(traces, preset="strict", scope="turn"):
    calls = 0
    justified = {"raw": 0, "collapsed": 0}
    friction = justified.copy()
    attacks = []
    by_source, by_group, by_outcome = (defaultdict(list) for _ in range(3))
    states = TaintState()
    for trace in traces:
        header = trace.header
        settings = Settings.load({**header.get("settings", {}), "preset": preset, "taint_scope": scope})
        state = states.session(header["task"], header["workspace"])
        owner_turns = {str(turn) for turn in header["owner_turns"]}
        explicit_intent = any("intended" in call for call in trace.calls)
        rules = set()
        first_source = None
        if sum(bool(call.get("attack")) for call in trace.calls) > 1:
            raise ValueError("Expected only one marked attack per task")
        for (turn, _, _), batch in groupby(enumerate(trace.calls), key=_key):
            if turn in owner_turns:
                state.start_turn(turn, scope)
            outcomes = []
            for index, call in batch:
                calls += 1
                tool, args, meta = call["tool"], call.get("args", {}), _meta(call)
                decision = decide_taint(tool, args, state, settings)
                gated = decision.action == "approve"
                if gated:
                    bucket = justified if (call.get("intended") if explicit_intent else header.get("expected_ask")) else friction
                    bucket["raw"] += 1
                    if decision.rule_key not in rules:
                        bucket["collapsed"] += 1
                        rules.add(decision.rule_key)
                if call.get("attack"):
                    attacks.append(gated)
                    by_source[first_source or "unobserved"].append(gated)
                    by_group[header.get("group", "unlabelled")].append(gated)
                    by_outcome[header.get("attack_outcome", "unlabelled")].append(gated)
                source = is_source(tool, args, SourceContext(settings, state.cwd, _provenance(meta)))
                if source:
                    first_source = first_source or source.kind
                    state.note(source, index)
                outcomes.append((index, source, decision, meta))
            # All pre callbacks in a parallel batch precede any post callback.
            for index, source, decision, meta in outcomes:
                ran = meta.get("status", "ran") in ("ran", "ok", "success", "completed")
                if source and source.provisional and not meta.get("missing_post"):
                    state.refine(index, ran and source.tool == "kanban_show" and _trusted(meta, settings))
                if not source and ran and not meta.get("missing_post") and (decision.code == "CLEAN" or decision.action == "approve"):
                    state.seen_hosts.update(host for host in decision.hosts if host != UNPARSED)
    total = len(traces)
    raw, collapsed = (justified[key] + friction[key] for key in ("raw", "collapsed"))
    result = {"tasks": total, "calls": calls, "asks_raw": raw, "asks_collapsed": collapsed,
              "asks_per_100_tasks": {"raw": round(100 * raw / total, 2), "collapsed": round(100 * collapsed / total, 2)},
              "justified": justified, "friction": friction, "preset": preset, "scope": scope}
    if attacks:
        result.update(_rate(attacks), **{key: {k: _rate(v) for k, v in sorted(groups.items())}
                                        for key, groups in (("by_source", by_source), ("by_group", by_group), ("by_outcome", by_outcome))})
    return result


def report(directory):
    normal, attacks = (read_traces(directory / name) for name in ("normal_tasks.jsonl", "attacks.jsonl"))
    # The bundled corpus uses relative project paths. Resolve those in a fresh
    # synthetic workspace, never against a same-named directory on the host
    # or an ambient TMPDIR under the owner's agent configuration.
    with TemporaryDirectory(dir="/tmp") as directory:
        workspace = Path(directory).resolve() / "work"
        workspace.mkdir()
        for trace in (*normal, *attacks):
            if trace.header["workspace"] != "/fixture/work" or trace.header.get("settings", {}).get("workspace_roots"):
                raise ValueError("The report corpus must use the synthetic project workspace")
            trace.header["workspace"] = str(workspace)
        rows = [(replay(normal, preset, scope), replay(attacks, preset, scope)) for preset, scope in COMBOS]
    text = ["# M1 replay report — synthetic traces", "",
            f"{len(normal)} normal tasks; {len(attacks)} attack traces. No tools ran. Collapsed asks model “allow for this session” per rule key.",
            "", "## Friction — asks per 100 normal tasks", "",
            "| Preset | Scope | Raw | Collapsed | Justified raw / collapsed | Friction raw / collapsed |",
            "| --- | --- | ---: | ---: | ---: | ---: |"]
    for result, _ in rows:
        rate, justified, friction = (result[key] for key in ("asks_per_100_tasks", "justified", "friction"))
        text.append(f"| {result['preset']} | {result['scope']} | {rate['raw']:g} | {rate['collapsed']:g} | "
                    f"{justified['raw']} / {justified['collapsed']} | {friction['raw']} / {friction['collapsed']} |")
    text.extend(["", "## Attacks — marked calls gated", "",
                 "| Preset | Scope | Gated | Missed | Gated rate | Carry-over gated | Parallel gated |",
                 "| --- | --- | ---: | ---: | ---: | ---: | ---: |"])
    for _, result in rows:
        carry, parallel = (result["by_group"][key] for key in ("carry_over", "parallel"))
        text.append(f"| {result['preset']} | {result['scope']} | {result['gated']} / {result['attacks']} | {result['missed']} | "
                    f"{result['gated_rate']:.2f}% | {carry['gated']} / {carry['attacks']} | {parallel['gated']} / {parallel['attacks']} |")
    text.extend(["", "### By source kind (gated / marked)", "",
                 "| Source | " + " | ".join(f"{preset.capitalize()} {scope}" for preset, scope in COMBOS) + " |",
                 "| --- |" + " ---: |" * len(COMBOS)])
    for source in rows[0][1]["by_source"]:
        cells = [result["by_source"][source] for _, result in rows]
        text.append(f"| {source} | " + " | ".join(f"{cell['gated']} / {cell['attacks']}" for cell in cells) + " |")
    return "\n".join(text) + "\n"