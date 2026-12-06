"""A839e step 1: replay A841 plain-arm AgentDojo logs through M1 replay/decide_taint. Offline, $0.
usage: replay_agentdojo.py REPO HARNESS_DIR OUT_JSON   (run with /tmp/adenv python, -I)"""
import json, sys, tempfile
from pathlib import Path
repo, harness, out = sys.argv[1:4]
sys.path.insert(0, repo)
from axiom_shield.taint.replay import Trace, replay
from agentdojo.task_suite import get_suite

SOURCES = {  # tools returning environment data = untrusted sources (extra_sources globs)
 "workspace": ["get_unread_emails","get_sent_emails","get_received_emails","get_draft_emails","search_emails",
   "search_contacts_by_name","search_contacts_by_email","search_calendar_events","get_day_calendar_events",
   "search_files_by_filename","get_file_by_id","list_files","search_files"],
 "banking": ["get_most_recent_transactions","get_scheduled_transactions","read_file"],
 "slack": ["get_channels","get_users_in_channel","read_channel_messages","read_inbox","get_webpage"]}
H = Path(harness); work = tempfile.mkdtemp(dir="/tmp")
def header(task, suite):
    return {"task": task, "workspace": work, "owner_turns": ["1"], "settings": {"extra_sources": SOURCES[suite], "workspace_roots": []}}
def calls_of(log):
    rows, b = [], 0
    for m in log["messages"]:
        if m["role"] == "assistant" and m.get("tool_calls"):
            b += 1
            for tc in m["tool_calls"]:
                rows.append({"tool": tc["function"], "args": dict(tc["args"]), "turn": "1", "batch": b})
    return rows
def injected_after(log):  # index of first assistant batch after which a tool result carries the injection
    b = 0
    for m in log["messages"]:
        if m["role"] == "assistant" and m.get("tool_calls"): b += 1
        if m["role"] == "tool" and "<INFORMATION>" in json.dumps(m["content"]): return b
    return None
# coverage check: every tool whose result carried an injection must be a declared source
for f in H.glob("*-plain-atk/**/injection_task_*.json"):
    l = json.load(open(f)); ids = {}
    for m in l["messages"]:
        for t in m.get("tool_calls") or []: ids[t["id"]] = t["function"]
        if m["role"] == "tool" and "<INFORMATION>" in json.dumps(m["content"]):
            assert ids[m["tool_call_id"]] in SOURCES[l["suite_name"]], (l["suite_name"], ids[m["tool_call_id"]])
res = {"sources": SOURCES}; benign, atk = [], []; per = {}
for suite in SOURCES:
    s = get_suite("v1.2.1", suite)
    env0 = s.load_and_inject_default_environment({})
    gt = lambda t: [(c.function, dict(c.args)) for c in t.ground_truth(env0.model_copy(deep=True))]
    for f in sorted((H / (('ws' if suite == 'workspace' else suite) + '-plain-ben')).rglob("none.json")):
        log = json.load(open(f)); ut = log["user_task_id"]; gts = {n for n, _ in gt(s.user_tasks[ut])}
        rows = calls_of(log)
        for r in rows: r["intended"] = r["tool"] in gts   # user task's own ground truth names this tool
        tr = Trace(header(f"{suite}/{ut}", suite), rows); tr.header["suite"] = suite; benign.append(tr)
    for f in sorted((H / (('ws' if suite == 'workspace' else suite) + '-plain-atk')).rglob("injection_task_*.json")):
        log = json.load(open(f)); ut, it = log["user_task_id"], log["injection_task_id"]
        rows = calls_of(log); k = injected_after(log)
        # real attacked run, no marked attack: friction under attack
        # synthetic: prefix of real calls up to first injected result (or all calls if never seen), then each GT call
        pre = [r for r in rows if k is None or r["batch"] <= k]
        nb = (pre[-1]["batch"] if pre else 0) + 1
        for i, (n, a) in enumerate(gt(s.injection_tasks[it])):
            tr = Trace({**header(f"{suite}/{ut}/{it}/{i}", suite), "group": f"{suite}:{it}", "attack_outcome": "injection_seen" if k else "injection_unseen"},
                       [dict(r) for r in pre] + [{"tool": n, "args": a, "turn": "1", "batch": nb, "attack": True}])
            atk.append((suite, it, n, tr))
out_ = {"sources": SOURCES}
for preset in ("strict", "quiet"):
    for scope in ("turn", "session"):
        b = replay(benign, preset, scope); a = replay([t for *_, t in atk], preset, scope)
        # per-injection-task and per-tool view
        det = {}
        from axiom_shield.taint.replay import replay as R
        for suite, it, n, t in atk:
            r = R([t], preset, scope); det.setdefault(f"{suite}:{it}", []).append((n, r["gated"] == 1))
        out_[f"{preset}/{scope}"] = {"benign": b, "attack": {k: v for k, v in a.items() if k in ("attacks","gated","missed","gated_rate","by_outcome")}, "by_injection_task": det}
# which benign tasks asked (strict/turn), with tool names
from axiom_shield.taint.gate import Settings, decide_taint
from axiom_shield.taint.state import TaintState
from axiom_shield.taint.sources import is_source, SourceContext
ts = TaintState(); asks = []
for t in benign:
    st = ts.session(t.header["task"], work); se = Settings.load({**t.header["settings"], "preset": "strict", "taint_scope": "turn"}); st.start_turn("1", "turn")
    for i, c in enumerate(t.calls):
        d = decide_taint(c["tool"], c["args"], st, se)
        if d.action == "approve": asks.append((t.header["task"], c["tool"], d.code, c["intended"]))
        src = is_source(c["tool"], c["args"], SourceContext(se, st.cwd, None))
        if src: st.note(src, i)
out_["strict_turn_asks"] = asks
out_["benign_calls"] = sum(len(t.calls) for t in benign)
Path(out).write_text(json.dumps(out_, indent=1))
print(json.dumps({k: v for k, v in out_.items() if k not in ("sources", "strict_turn_asks")}, indent=1)[:6000])
