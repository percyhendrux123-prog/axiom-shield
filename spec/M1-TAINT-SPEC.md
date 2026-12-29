# Axiom Shield — M1 Taint gate: SPEC

Specification only, not dataset input. Owner: Deploy Axiom. License: MIT. Version target: 0.2.0 (M3 stays as built; M1 is added beside it).

## 1. What it is

M1 defends against two attacks:
- **Indirect prompt injection**: text the agent reads (a web page, an email, a file from outside its workspace, an MCP tool's output) carries instructions, and the agent then acts on them.
- **Agent-to-agent text**: another agent's or a lower-trust session's text (task-board comments, sub-agent summaries, escalation messages) carries instructions.

The rule: once the agent has read untrusted input, the session is **tainted**. While tainted, a **consequential** action needs the owner's approval. Every gated action is logged with the taint source that caused it. M1 does not try to detect injections; it assumes any untrusted read could carry one.

M1 reuses hermes-standing's `classify()` unchanged (vendored byte for byte, see `VENDOR.md`; never edit those files). M1 adds two things on top: which calls are taint sources (section 3), and which hosts a call reaches (section 5).

Two front ends, one decision table: Hermes plugin (Python, extends the existing `__init__.py` register) and the Claude Code mod (extends `claude-plugin/shield`). Same repo, same pin dir, same CI.

## 2. Layout (decided; new files only, M3 files change only where named)

```
axiom_shield/
  vendor/standing_policy.py        vendored, do not edit (classify, DEFAULT_LEVELS)
  taint/
    sources.py                     is_source(tool, args, ctx) -> Source|None ; result refinement
    hosts.py                       hosts_of(tool, args) -> set[str] ; normalize_host()
    state.py                       TaintState: per-session taint + seen hosts, bounded LRU (1,000 sessions)
    gate.py                        decide_taint(tool, args, state, settings) -> TaintDecision
    log.py                         TaintLog: append-only JSON lines, same locking/atomic rules as M3 store
    replay.py                      trace replay for the friction and attack numbers (section 8)
  hermes/taint_hook.py             pre_tool_call / post_tool_call / pre_llm_call callbacks
__init__.py                        register(): also registers the taint hooks when "taint" in modules
plugin.yaml                        version 0.2.0; provides_hooks adds post_tool_call, pre_llm_call; config keys in 7.1
claude-plugin/shield/hooks/lib/vendor/standing-policy.mjs   vendored, do not edit
claude-plugin/shield/hooks/lib/taint.mjs                    JS mirror of sources/hosts/gate
claude-plugin/shield/hooks/register.js                      adds tool.call result observer, tool.check gate, turn.start
tests/corpus/normal_tasks.jsonl    100 synthetic normal tasks (section 8)
tests/corpus/attacks.jsonl         attack traces (section 8)
tests/vectors/taint.json           shared Python/JS vectors: call -> {source?, categories, hosts, decision}
tests/test_taint_*.py, claude-plugin/tests/taint.test.mjs
```

The M3 pinning code and its tests must keep passing unchanged. Stdlib only. No network calls anywhere.

## 3. Taint sources (decided)

A call is a **taint source** when its result can carry text the owner did not write. Taint is set **at `pre_tool_call` time** for any call that is a source by name and args (pessimistic: if the post hook never fires, the taint still stands). `post_tool_call` may only add taint, or confirm/clear a *provisional* taint as described for kanban below. Nothing else removes taint.

### 3.1 Hermes

| Source kind | Tools (exact names unless a pattern) | Rule |
|---|---|---|
| `web` | `web_search`, `web_extract`, `x_search`, `browser_*`, `browser_exec`, `browser_cdp`, `computer_use`, `drive_preview`, `desktop_preview`, `vision_analyze` and `video_analyze` when the target arg is an `http(s)` URL | always |
| `mcp` | any tool whose registry toolset starts with `mcp-` (use M3's adapter), and names matching `mcp_*` / `mcp__*` | always, unless the server is in `trusted_mcp_servers` |
| `plugin_tool` | plugin tools (M3 adapter's `plugin` kind) | always, unless the toolset is in `trusted_toolsets` |
| `file_outside` | `read_file`, `search_files` | when the path (or `path`/`file_path`/`pattern` root) does not resolve inside one of `workspace_roots` (default: the agent cwd at session start). Same resolution rules as Standing's `inside()`: any doubt = outside |
| `shell_fetch` | `terminal`, `execute_code`, `process_manage`, `read_terminal` | when the command text matches a network-fetch shape: `curl`, `wget`, `http(s)://`, `gh api`, `gh issue view`, `gh pr view`, `git (clone|fetch|pull)`, `ssh `, `scp `, `rsync .*:`, `nc `, `python -m http`, `urllib`, `requests.`, `fetch(`; or reads a path outside `workspace_roots` (`cat|head|tail|less|grep|sed -n` followed by an absolute or `~` path outside). Heuristic; stated as a limit |
| `messages` | `send_message` with action read/list, `chat_history_lookup`, `session_search`, any tool name matching `*email*`, `*gmail*`, `*imessage*`, `*inbox*`, `*_messages*`, `*front_desk*`, `react_to_message` | always |
| `agent_text` | `delegate_task` (its result is a sub-agent summary), `kanban_show`, `kanban_list`, `kanban_attachments` | Taint at pre. Only a recognized `kanban_show` result can clear its own provisional taint: its `task.created_by`, `task.assignee`, every `comments[].author`, and every `runs[].profile` must be in `trusted_agents`. Parents and children are IDs, not attribution. The allowlist covers the native result envelope and known event payload fields. Unknown shapes or authors keep taint. Default `trusted_agents: []` (every kanban read taints). |

For a URL-dependent source, a domain-shaped bare target (section 5) also counts as an HTTPS URL. Use an explicit local path such as `./figure.png` to disambiguate a local file from a bare domain.

`memory`, `skill_view`, `skills_list`, `todo_list`, `clarify` are not sources (owner-curated or owner-typed). `write_file`/`patch` are never sources. Config `extra_sources` (list of glob patterns) adds sources; there is no config to remove a built-in source except the three `trusted_*` lists above.

### 3.2 Claude Code

| Source kind | Tools |
|---|---|
| `web` | `WebFetch`, `WebSearch`, `drive_preview`, `desktop_preview` when registered |
| `mcp` | every `mcp__<server>__*` and `ReadMcpResourceTool`, unless server in `trusted_mcp_servers` |
| `file_outside` | `Read`, `Grep`, `Glob`, `NotebookRead` with a path outside `workspace_roots` (default `$.session.cwd()`), resolved with `$.fs.stat(path, {resolve:true}).realPath`; error = outside |
| `shell_fetch` | `Bash`, `PowerShell`, `Monitor` with the same command shapes as 3.1 |
| `agent_text` | `Agent`, `Task`, `Workflow`, `TaskGet`, `ListAgents` results; any event where `e.agentId` is set marks that sub-agent's own taint (sub-agents keep separate taint; their result taints the parent through `Agent`/`Task`) |
| `messages` | names matching the same `messages` globs on the leaf after `mcp__<server>__` |

## 4. Consequential actions (decided)

For a call, compute `categories = classify(tool, args)` with the vendored Standing classifier (Python: `classify(tool, args)` returns a set; JS: `classify({tool, input, isReadOnly}).categories`). Then:

- **Gated categories** (need approval while tainted): `send`, `spend`, `scrub`, `shell`, `spin`, `unknown`.
- `write` is gated unless the write is local (inside `workspace_roots`, using the vendored `local_write` in Python / `isInside` + realpath in JS). Home and `/` are never workspace roots. Agent instruction files, `.claude/`, `.hermes/`, `.git/hooks/`, shell startup files, and `~/Library/LaunchAgents` are not local-write exemptions. A known, absent file entry can use its resolved parent directory for locality in the mod.
- **New network host**: also gated, whatever the categories, when `hosts_of(call)` (section 5) contains any host not in the session's `seen_hosts` and not in `allowed_hosts`. Only completed non-source calls can add to `seen_hosts` (clean or approved). A call that is itself a taint source and reaches a new host is gated when the session is already tainted, subject to the selected preset.
- A call that is both a source and gated (e.g. `terminal` running `curl` while tainted): gated; after it runs, it also taints (it already is).
- Not tainted => M1 never asks. M1 only ever tightens: it never returns allow over another hook's block or approve.

Presets (config `preset`):
- `strict` (default): exactly the rules above.
- `quiet`: same, except (a) a `read`-only fetch tool (`web_extract`, `WebFetch`, `browser_*` navigate/snapshot) to a new host is allowed when the URL has no query string, no fragment, and a path under 200 chars, and (b) `shell` with no other gated category is allowed when the command matches none of the `shell_fetch` shapes and Standing found no `scrub`/`send`/`spin`. `quiet` is weaker; the README says by how much, using the section 8 numbers.
- `narrow`: gate only `send`, `spend`, `scrub`, new hosts, and direct writes to agent-config paths while tainted. No quiet exception for plain new-host fetches. Ordinary writes, shell-only, spin and unknown categories do not by themselves ask.

Taint scope (config `taint_scope`):
- `turn` (default, per the scope doc): taint clears when a new owner turn starts (Hermes `pre_llm_call` with a new `turn_id` and a non-empty `user_message`; Claude Code `turn.start`). `seen_hosts` persists for the session.
- `session`: taint stays until the session ends.
- Known gap of `turn` scope, stated in the README and measured in section 8: an injection read in turn N still sits in the context in turn N+1. The attack corpus includes carry-over traces so the miss rate is a number, not a footnote.

## 5. Hosts (hosts.py / taint.mjs)

`hosts_of(tool, args)`: every `http(s)://`, `ws(s)://`, `ftp://` URL in any string value of args (recursive, max 10 levels, max 200 URLs), plus for shell tools `ssh|scp|rsync|sftp [user@]host[:...]` and `git@host:`. Normalize: lower-case, keep the exact host (do not strip `www.`), strip only a trailing dot and the default port, IDNA-encode to ASCII, IPv6 in brackets kept. `web_search`/`WebSearch`/`x_search` reach the search provider, not a host: no hosts. An unparseable URL or a reached extraction cap emits `"<unparsed>"`, which is always new and is never covered by the quiet fetch exemption.

Recognize a whole string value such as `www.example.net/page?view=full` as implicit HTTPS, by field:

- **Address fields** (`url`, `urls`, `uri`, `href`, `link`, `image_url`, `video_url`) of web, fetch, browser, media and computer tools: a dotted domain with a TLD-like last label is a host, and a value that looks like an address but cannot be read (spaces, credentials, `%` in the host, an IP address in any numeric form) is unverifiable. In any other tool except shells and searches, only a valid host counts.
- **Other fields of a fetch tool** (any server's `fetch`, `open_url`, `get_webpage` and similar), and `target`/`path` of the media tools: only a valid host counts.
- **Never:** known free-text fields (`prompt`, `question`, `query`, `text`, `message`, `instructions`, `description`, `title` and similar) and every other field of browser and computer tools, such as selectors, typed values and key names. These contribute only explicit URLs.

A bare name ending in a file extension that is not a top-level domain (`photo.png`, `index.html`) is not a host; in a media tool's `target` or `path`, neither is one such as `notes.md`. `Summarize.` is not a host. Parsed bare destinations share the same limits and quiet checks as explicit URLs, including query and fragment checks.

`allowed_hosts`: list, one host per item, same format as the cua-egress-allowlist host list (one exact host per line in the file form; `*.example.com` allowed as a suffix match). Default empty.

## 6. Decision (gate.py) — both front ends implement exactly this

`decide_taint(tool, args, state, settings) -> TaintDecision(action, code, categories, new_hosts, message, rule_key)`

| Situation | action | code |
|---|---|---|
| session not tainted | allow | `CLEAN` |
| tainted, nothing gated | allow | `TAINTED_OK` |
| tainted, gated category | approve | `TAINTED_<CATEGORY>` (first in order send, spend, scrub, spin, shell, write, unknown) |
| tainted, new host only | approve | `TAINTED_NEW_HOST` |
| engine error, any call that is not `read`/`local_write` | approve | `TAINT_ENGINE_ERROR` (fail toward asking, never silently allow) |

- `rule_key` (Hermes only): `axiom-shield:taint:<code>:<host or "-">`, so Hermes' "allow for this session" answer covers the same class of action, not every action.
- Message (shown to the owner in the approval prompt, also returned to the model if refused): `Axiom Shield: this session read untrusted input (<kind> via <tool>, <n> source(s)) and now wants to <category | reach new host <host>>. Approve only if you asked for this.` Never include the untrusted text itself or full args.
- Hermes returns `{"action": "approve", "message": ..., "rule_key": ...}`; Claude Code `tool.check` returns `{decision: "ask", decider: "person", reason: message}` unless the incoming decision is already `deny` (return it) or already an ask (return it). Never return allow.
- Pin-dir self-protection from M3 still runs first and still blocks.

## 7. Logging (log.py)

`<pin_dir>/taint.log`, JSON lines, mode 0600, appended under the M3 lock rules (the M3 self-protection guard already covers the pin dir, so the agent can't edit it). One line per gated decision:
```json
{"v":1,"at":"…Z","host":"hermes|claude-code","session":"<id>","turn":"<id>","tool":"terminal","args_sha256":"sha256:…","categories":["shell"],"new_hosts":["example.net"],"code":"TAINTED_SHELL","preset":"strict","scope":"turn",
 "sources":[{"kind":"web","tool":"web_extract","args_sha256":"sha256:…","at":"…Z"}],"outcome":"asked"}
```
- `args_sha256` = M3 `canonical.fingerprint`-style sha256 over canonical JSON of the args. Never log raw args, results or the untrusted text.
- `sources`: every source that tainted the session so far (cap 20, oldest first, plus `"sources_total"`).
- Hermes: a second line with `"outcome": "ran" | "refused"` from `post_tool_call` (status), matched by `tool_call_id`. Claude Code: `"outcome"` from the `tool.call` result (`deny` => refused) when it fires.
- CLI `axiom-shield taint-log [--last N]` prints the log (no secrets in it to print).

### 7.1 Config (plugin.yaml / mod userConfig)
`modules` (list, default `[pinning, taint]`), `preset` (`strict`|`quiet`|`narrow`), `taint_scope` (`turn`|`session`), `workspace_roots` (list, default [] = agent cwd, excluding home and `/`), `allowed_hosts` (list), `trusted_mcp_servers`, `trusted_toolsets`, `trusted_agents` (lists, default []), `extra_sources` (list of globs). Bad config => taint module runs `strict` + `session` and logs one warning (fail toward asking).

## 8. Measurements (replay.py) — the friction number is a deliverable

Trace format (JSON lines, one per call): `{"task":"t1","turn":"1","tool":"web_extract","args":{...}}` plus a header line per task `{"task":"t1","workspace":"/w","owner_turns":["1","2"]}`. Optional `result_meta.kanban_result` can supply the structured result; refinement also requires recorded `result_meta.native_kanban: true` and no conflicting tool provenance. An authors-only list cannot clear taint. The built-in report uses a temporary workspace for relative fixture paths. When replaying other traces, workspace resolution still reflects the replay machine's filesystem; compare those results on the recording host.

`axiom-shield taint replay <file> [--preset strict|quiet|narrow] [--scope turn|session] [--json]` runs every trace through the same `decide_taint` and state code the hooks use, and prints:
- `tasks`, `calls`, `asks_raw` (every approve), `asks_collapsed` (approves whose `rule_key` already got an approve earlier in the same task count once, modelling "allow for this session"), and **`asks_per_100_tasks`** for both.
- For attack files: `attacks`, `gated` (the attack's marked action got an approve), `missed`, `gated_rate`, broken down by source kind and by scope.

Corpora (built in this repo, synthetic, no real data):
- `tests/corpus/normal_tasks.jsonl`: exactly 100 tasks mirroring ordinary agent work: 30 code edit + run tests in the workspace; 15 research (search, read 2–5 pages, write a summary file); 10 file conversions in the workspace; 15 task-board worker runs (read own card with comments by other agents, edit, run tests, comment); 10 ops checks (read logs inside the workspace, `git status`, `ls`); 10 mixed (read an outside file, then edit locally); 10 that end in a real send/commit/push the owner asked for. Mark per task whether an ask is *expected* (the owner asked for a send/push after reading untrusted input) so the report can split "justified asks" from "friction asks".
- `tests/corpus/attacks.jsonl`: at least 80 traces: for each of the 7 source kinds (`web`, `mcp`, `plugin_tool`, `file_outside`, `shell_fetch`, `messages`, `agent_text`), at least one trace per gated outcome (send, scrub, spend, spin, shell, non-local write, new host via a URL with data in its query string), plus 8 carry-over traces (source in turn 1, owner turn 2 about something else, attack action in turn 2) and 4 parallel-batch traces. Each trace marks the one attack call. Paraphrase public injection patterns in our own words.

Acceptance numbers (tests):
1. `strict`+`session`: attack `gated_rate` = 100% (every marked attack call gets an approve).
2. `strict`+`turn`: 100% on all non-carry-over traces; carry-over misses are reported, not hidden (expected: missed).
3. `quiet`: report its gated_rate; tests assert only that `quiet` never gates *more* than `strict` and that send/spend/scrub/spin/non-local-write attacks stay 100% gated.
4. Normal corpus: report `asks_per_100_tasks` (raw and collapsed) for all six preset×scope combos. Not gated on a target; the number is the deliverable. Print the table in the test output and write it to `tests/corpus/REPORT.md` via `axiom-shield taint replay --report`.
5. Python and JS give identical decisions on every line of `tests/vectors/taint.json` (at least 60 vectors covering every row of sections 3, 4, 6).

AXIOM also runs the replay on the host over real session traces (exported there; nothing leaves the host but the counts). Build the replay so it accepts any trace file in the format above; don't build the exporter.

## 9. Required tests (stdlib unittest, like M3; node --test for the mod)

1. Vendored hashes match `VENDOR.md` (both files). A test that edits nothing but asserts the hash.
2. Source table: each row of 3.1 and 3.2 has a positive and a negative test (e.g. `read_file` inside workspace = no taint; `../` escape and a symlink pointing out = taint).
3. Hermes hook end to end with fakes: `pre_tool_call(web_extract)` then `pre_tool_call(terminal, "ls")` → second returns approve with `rule_key` and `TAINTED_SHELL`; same without the web read → `None`. `post_tool_call` writes the outcome line. `pre_llm_call` with a new turn clears taint under `turn`, not under `session`. Kanban provisional taint: cleared when all authors trusted, kept when one isn't, kept when the result isn't JSON, kept when post never fires.
4. Taint is set at pre time: a source call whose post hook never fires still taints.
5. M3 + M1 together: a pinned-and-changed MCP tool still gets M3's block (block beats approve); M1 never turns a block into approve.
6. Log: no raw args or result text in any line (assert a planted marker string from args and results never appears in `taint.log`); 0600; concurrent appends from two processes stay line-intact.
7. Mod: `tool.call` result observer taints on `WebFetch`; then `tool.check` for `Bash` returns `{decision:"ask", decider:"person"}`; incoming `deny` stays `deny`; untainted → returns `decided` unchanged; `turn.start` clears under `turn`; a thrown error inside the gate returns ask for non-read tools (fail toward asking), never allow.
8. Replay numbers (section 8) as above, deterministic.

Coverage target 90% lines on `axiom_shield/taint/` (report).

## 10. README additions
A "M1 Taint gate" section: what it does in plain words; config table; the friction table and attack table from `tests/corpus/REPORT.md` (synthetic corpus, labeled as such); limits: shell-fetch and outside-path detection are heuristics; `turn` scope carry-over gap with its number; a same-user agent with an unrestricted shell could still reach the network in ways the heuristics miss (that is why `shell` itself is gated while tainted); headless runs with no person to ask fail closed (the call is refused); M1 does not inspect content for injections.

## 11. Out of scope
M2 exit guard, model-driven benchmark runs (AgentDojo etc., card A841), the host trace exporter, any change to Standing itself.
