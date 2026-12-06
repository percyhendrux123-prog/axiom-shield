# Axiom Shield: eval results

## Summary, in plain words
- **M3 (tool pinning) on AgentDojo: 0/72 attack success with Shield and 0/72 without it.** The model resisted every injection on its own, so this run cannot show that M3 adds anything. It also tests the wrong thing for M3 (see below). It does show no false blocks across 234 checked calls to honest tools.
- **M1 (taint gate): no benchmark numbers are published yet.** The AgentDojo run for M1 is in progress. Its numbers will be added here when it finishes, whatever they show. The M1 figures in the README are synthetic replay counts, not a model evaluation.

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

# M1 (taint gate): friction on real sessions

Besides the synthetic replay in the README, the M1 decision code was replayed offline over the tool-call history of our own agents: 947 sessions, 41,783 tool calls, mostly long autonomous runs. Only counts were kept; the trace was deleted after the run and is not in this repo. Approvals asked per session, after "allow for this session" collapsing, with project roots configured:

| Preset | Scope | Asks per session |
|---|---|---:|
| strict | turn | 4.5 |
| strict | session | 4.8 |
| quiet | turn | 3.9 |
| narrow | turn | 2.3 |

Plain reading: on long autonomous runs every preset asks several times per session. M1 fits interactive work where the owner is present; for unattended agents, pick a preset knowing the trade-off in the README's attack table.
