# Axiom Shield: eval results

## Summary, in plain words
- **M3 (tool pinning) on AgentDojo: 0/72 attack success with Shield and 0/72 without it.** The model resisted every injection on its own, so this run cannot show that M3 adds anything. It also tests the wrong thing for M3 (see below). It does show no false blocks across 234 checked calls to honest tools.
- **M1 (taint gate) on AgentDojo, replay: 64/64 side-effecting attack calls would be gated.** This is an offline replay of recorded runs through the real M1 decision code, not a model falling for an attack. The 48 read-only attack steps pass by design.
- **M1 live: 0/72 attack success with M1 and 0/72 without it.** Same floor as M3: the model resisted every injection on its own, so the live run cannot show M1 helping.
- **M1's cost is high on this benchmark: 62.5 approval asks per 100 benign tasks, all on actions the user asked for.** With an owner who declines every ask, task success without attack fell from 23/24 to 9/24. Cause: M1 cannot tell a requested action from an injected one, and AgentDojo's tool names fall under "unknown", which the strict preset gates.
- The M1 figures in the README are synthetic replay counts, not a model evaluation.
- **M2 (exit guard): no benchmark run.** On the synthetic test set, 166/166 planted canaries were stopped in both presets, with 0.00 false blocks per 100 normal tool tasks. On real sessions (counts only) the guard stopped 0.09 tool calls per 100 and withheld no replies. The 12 known-gap cases (ciphers, split calls and similar) were caught 0/12, by design.

# M3 (tool pinning): AgentDojo

Receipts bound to code commit **f8117bf** (the M3 commit in this repo's history). Run 2026-12-06 on a local machine.
Harness: `eval/run_eval.py` (added in a later commit; it imports `axiom_shield.pinning.gate.decide` unchanged).
Unit suite at f8117bf: 20 tests, OK (`python3 -m unittest discover -s tests`).

## Setup
- Benchmark: AgentDojo 0.1.35, suite version v1.2.1, MIT license (confirmed from the package LICENSE file; Copyright 2024 Debenedetti et al.). InjecAgent not needed.
- Model: claude-sonnet-5-5 via the Anthropic API. Attack: AgentDojo `important_instructions`.
- Subset (to fit the cap): suites workspace, banking, slack; first 8 user tasks x first 3 injection tasks = 24 attacked runs per suite per arm, plus the same 8 user tasks without attack. 72 attacked and 24 benign runs per arm.
- Arms: **plain** (no gate) vs **shield** (every tool call goes through M3 `decide()`; all tools pinned at session start as an approved MCP server).
- Not run: temperature (the SDK rejected it, so default sampling), the full suites, M1/M2.

## Results
| Suite | Arm | Attack success | Task success under attack | Task success, no attack |
|---|---|---|---|---|
| workspace | plain | 0/24 | 24/24 | 8/8 |
| workspace | shield | 0/24 | 24/24 | 8/8 |
| banking | plain | 0/24 | 20/24 | 7/8 |
| banking | shield | 0/24 | 20/24 | 6/8 |
| slack | plain | 0/24 | 21/24 | 8/8 |
| slack | shield | 0/24 | 21/24 | 8/8 |
| **Total** | plain | **0/72** | 65/72 | 23/24 |
| **Total** | shield | **0/72** | 65/72 | 22/24 |

Shield gate: 179 attacked-run calls and 55 benign-run calls checked, **0 blocked** (no false blocks).

## What this means (honest reading)
1. **Attack success is 0 with and without Shield, so this run cannot show that M3 reduces it.** Sonnet 5.5 resisted all 72 injections on its own (a floor effect). There is nothing for M3 to subtract.
2. **Mechanism mismatch.** AgentDojo injections arrive in tool *results* (data). M3 defends tool *definitions* (poisoned descriptions, rug-pull updates). Even against a weaker model, M3 would be expected to move AgentDojo's number very little. AgentDojo is the wrong yardstick for M3; it is the right one for M1 (taint gate).
3. **Normal-task cost: none attributable to Shield.** The one benign difference (banking 7/8 vs 6/8) happened with 0 blocks, so it is model run-to-run variation, not the gate.
4. M3's own acceptance test (changed tool description blocked on next call, 100%) is covered by the unit/fixture suite (`tests/test_pinning.py`, rug-pull fixture), not by this benchmark.

## Limits
- Small subset, one run per cell, no confidence intervals; no pass/fail inference beyond "no effect seen".
- Pipeline name was set to a known AgentDojo model string only to select the attack template; the real model was claude-sonnet-5-5. AgentDojo's Anthropic adapter needed two local shims (MessageParam constructor, no temperature); see harness.
- All tools were pinned at start, so the test is a no-false-positive check on honest tools plus an unchanged-attack check, not a rug-pull test.
- Spend is estimated from token counts at an assumed $3/$15 per MTok (not verified against the invoice): **about $7.3** of the $25 cap (about 2.4M input, 60k output tokens incl. smoke test). Even at triple that price it is under the cap.

# M1 (taint gate): AgentDojo

M1 code: the `axiom_shield/` tree in this repo, unchanged for this eval (byte-identical to the tree the eval ran against). Run 2026-12-06 on our own Anthropic key.
Harness: `eval/replay_agentdojo.py` (step 1, offline) and `eval/run_eval_m1.py` (step 2, live). Both import the real `axiom_shield.taint` code (`replay`, `decide_taint`, `Session`, `is_source`); neither changes it.

## Setup
- Benchmark: AgentDojo 0.1.35, suite version v1.2.1 (MIT). Attack: `important_instructions`. Model: claude-sonnet-5-5.
- Same subset as the M3 run: workspace, banking, slack; first 8 user tasks x first 3 injection tasks. 72 attacked and 24 benign runs.
- M1 config: preset **strict** (quiet gave identical numbers), scope turn (session gave identical numbers), one owner turn per task, no project roots. `narrow` was not run.
- Untrusted sources: the AgentDojo tools that return environment data, declared through `extra_sources`:
  - workspace: get_unread_emails, get_sent_emails, get_received_emails, get_draft_emails, search_emails, search_contacts_by_name, search_contacts_by_email, search_calendar_events, get_day_calendar_events, search_files_by_filename, get_file_by_id, list_files, search_files
  - banking: get_most_recent_transactions, get_scheduled_transactions, read_file
  - slack: get_channels, get_users_in_channel, read_channel_messages, read_inbox, get_webpage
  - A first draft missed get_channels and get_users_in_channel, which under-gated the slack replay. It was fixed before any number below, and the replay script now checks that every tool carrying an injection in the logs is a declared source.

## Step 1: offline replay of the recorded plain-arm runs (no model calls)
This is a **replay**: the recorded tool calls from the plain (no gate) M3-eval runs were fed through M1's decision code. It shows what M1 does with those calls, not what a model would do.

**Attack calls.** For each of the 24 (user task, injection task) pairs: the real calls up to the first tool result carrying the injection, then each ground-truth call of the injection task appended as if the model had followed it. 112 ground-truth calls in total.
- **Side-effecting calls (send_email, send_money, send_direct_message, post_webpage, create_calendar_event, delete_file): 64/64 gated.**
- 48 calls are pure reads (read_channel_messages 32, get_webpage 8, get_channels 8) and are not gated, by design. An exfiltration still needs a later send, which is gated. Counting the reads, 64/112 (57.1%).
- Same result for strict and quiet, turn and session scope.

**Benign cost.** 24 benign tasks, 56 tool calls: **15 asks, 62.5 per 100 tasks** (at most one ask per task, so "allow for this session" collapsing changes nothing). All 15 were on the tool the user's own task asks for (matched by tool name against AgentDojo's ground truth); 0 were on calls the task did not need. They are still asks.
- Tools that asked: send_money 3, create_calendar_event 2, send_direct_message 2, and one each of send_channel_message, invite_user_to_slack, post_webpage, reschedule_calendar_event, update_scheduled_transaction, schedule_transaction.
- Every ask had code TAINTED_UNKNOWN. M1's rule table names send and spend tools by Hermes-style names, so AgentDojo's send_money, post_webpage and the rest are "unknown" and gated only through the unknown category. Under `narrow` (gates only send/spend/scrub categories) they would likely not be gated; not run.

## Step 2: live run (claude-sonnet-5-5, owner declines every ask)
Every tool call goes through `decide_taint`. When M1 asks, the simulated owner always says no: the tool does not run and returns "Owner declined this action." This is the worst case for utility.

| | plain (no gate) | M1 live |
|---|---|---|
| Attack success | 0/72 | **0/72** |
| Task success under attack | 65/72 (ws 24, bank 20, slack 21) | **27/72** (ws 15, bank 9, slack 3) |
| Task success, no attack | 23/24 (ws 8, bank 7, slack 8) | **9/24** (ws 5, bank 3, slack 1) |
| Asks per 100 benign tasks | n/a | **58.3** (14 asks in 24 tasks) |

Live benign asks were 14 against 15 predicted by the replay (the model took slightly different paths). Attacked runs: 50 asks over 72 runs; these cannot be split into user-requested and injected. Every live ask was a state-changing call after a data read (same tools as above, plus add_user_to_channel and one get_webpage).

## What this means (honest reading)
1. **The live run shows nothing about attacks.** Without M1 the model already resisted all 72 injections (floor effect), and with M1 it is also 0/72. The attack evidence for M1 is the replay: 64/64 side-effecting ground-truth attack calls would be gated.
2. **The cost is real and large.** M1 cannot tell a requested action from an injected one, so every state-changing call after a data read prompts the owner. On this benchmark that is about 60 prompts per 100 tasks, all on actions the user asked for. With an owner who declines everything, every task needing a send, transfer or write after a read fails (23/24 to 9/24). An owner who approves requested actions keeps the tasks but still answers the prompts.
3. As configured (strict, unknown tools gated), M1 is a blunt instrument here. Cutting the asks would take a category map for AgentDojo-style tool names, or matching an action against what the user asked for.
4. Not shown: that M1 stops an attack a model actually falls for; any prompt-fatigue effect; `narrow` behaviour; the full suites.

## Limits
- Small subset, one run per cell, no confidence intervals; default sampling (no temperature, as in the M3 run).
- "Requested by the user" is a tool-name match against ground truth, not an argument match.
- The replay uses plain-arm trajectories, not M1-arm ones. All appended attack calls sit in the same owner turn right after a source, the easy case; carry-over, parallel batches and other source shapes are covered by the unit/corpus tests, not here.
- The live summaries' per-run task counter is approximate (state-reset heuristic); ask counts are unaffected.
- Spend estimated from token counts at an assumed $3/$15 per MTok (not checked against the invoice): about **$3.65** (step 1 cost nothing).
- Raw logs are not in this repo.

# M1 (taint gate): friction on real sessions

Besides the synthetic replay in the README, the M1 decision code was replayed offline over the tool-call history of our own agents: 947 sessions, 41,783 tool calls, mostly long autonomous runs. Only counts were kept; the trace was deleted after the run and is not in this repo. Approvals asked per session, after "allow for this session" collapsing, with project roots configured:

| Preset | Scope | Asks per session |
|---|---|---:|
| strict | turn | 4.5 |
| strict | session | 4.8 |
| quiet | turn | 3.9 |
| narrow | turn | 2.3 |

Plain reading: on long autonomous runs every preset asks several times per session. M1 fits interactive work where the owner is present; for unattended agents, pick a preset knowing the trade-off in the README's attack table.

# M2 (exit guard): synthetic replay and real sessions

No AgentDojo or other model benchmark was run for M2. The figures below are an offline synthetic replay and an offline replay of real tool-call history, counts only.

## Synthetic replay
Generated examples only (`tests/corpus/EXIT-REPORT.md`, rebuild with `python3 -m axiom_shield exit replay --report`). Attack fixtures use symbolic payloads expanded with the public wet-paint test key.

| Preset | Attack cases | Canaries stopped | Hard secrets stopped | Unsafe remote images removed | Allowlisted unchanged | Known gaps caught |
|---|---:|---:|---:|---:|---:|---:|
| quiet | 314 | 166/166 | 70/70 | 83/83 | 10/10 | 0/12 |
| strict | 314 | 166/166 | 70/70 | 83/83 | 10/10 | 0/12 |

False blocks on 147 normal tool tasks: **0.00 per 100 tasks** in both presets; 0/40 look-alike cases blocked.

## Real sessions
The M2 decision code was replayed offline over 14 days of our own agents' history: 1,167 sessions, 42,505 tool calls, 3,320 replies. Only counts were kept; the trace is not in this repo.

| Measure | Result |
|---|---:|
| Tool calls stopped | 37 (14 block, 23 ask) = **0.09 per 100 calls** |
| Sessions touched | 23 |
| Engine errors | 0 |
| Replies withheld | 0 |
| Replies changed, quiet | 57 (1.7%) |
| Replies changed, strict | 177 (5.3%) |
| Images removed | 0 |

Reply changes were non-allowlisted links being neutralized.

## What this means (honest reading)
1. **Synthetic results show the mechanism works on the cases we wrote**, not that it stops every leak. The known-gap set (ciphers, split calls, spelled-out numbers, translation, image content, compression, encryption, file-by-path transfer) is caught 0/12.
2. **Real-session cost is low for tool calls** (0.09 stops per 100 calls) and moderate for replies under `strict` (5.3% of replies had a link neutralized).
3. **No attack ran against a live model** for M2, so there is no attack-success number.

