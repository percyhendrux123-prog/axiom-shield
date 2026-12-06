# Axiom Shield — M2 Exit guard: SPEC

Specification only, not dataset input. Owner: Deploy Axiom. License: MIT. Version target: 0.3.0 (M3 and M1 stay as built; M2 is added beside them).

## 0. Reply-rewrite hook check (done by the maintainer on the host, 2026-12-06; decided)

Both hosts can rewrite the agent's reply, so M2 v1 **rewrites** replies on both. It does not fall back to flag-only.

- **Hermes** (hermes-agent a6d60ed): `transform_llm_output(response_text, session_id, model, platform, **kw) -> str | None` fires once per turn, before delivery and before the assistant row is stored; first non-empty string wins. Registered with `ctx.register_hook("transform_llm_output", cb, hold_stream=True)` the profile's replies are not streamed: the user sees only the rewrite, and if the hook raises or times out the user gets a "reply withheld" notice, never the original. Limits to state: another plugin's earlier non-empty rewrite wins over ours; with `hold_stream` interim commentary between tool calls is dropped; tool-progress and reasoning displays are not the reply and are not covered; safe-worker mode disables all plugin hooks.
- **Claude Code** (mods API, types from anthropics/claude-code `mods/types/claude-code.d.ts`): `turn.step` is a streaming hook (`async function*`). `TurnStepTextChunk {kind:'text', index, text}` and `TurnStepThinkingChunk` pass through it, and "what leaves the outermost hook is what is shown and recorded". A hook that rewrites text chunks rewrites both the screen and the transcript. `turn.complete` is observe-only (it can add a line under the answer, not change it). Limits to state: thinking a hook rewrites is shown rewritten but the transcript keeps the model's signed thinking block; another mod outside ours in the chain sees the raw text first; runtime on the host's installed build (2.1.330) is unverified until the maintainer's live check.

Tool arguments are guarded at the tool layer on both hosts (Hermes `pre_tool_call` block; Claude Code `tool.call` deny). M2 never rewrites tool arguments; it blocks the call.

## 1. What it is

M2 stops data leaving through channels the agent is allowed to use:
- **Reply channel**: a reply that renders a remote markdown image makes the viewer's client fetch that URL, so data placed in the URL leaves with no click. Links leave on one click.
- **Tool channel**: a tool call whose URL, body or headers carry a secret, or one of our planted canary tokens.

Canaries are marks we plant in our own data (a fake key, a fictional fact). If one ever appears in a reply or an outbound tool argument, the data it was planted in is leaving. Canary format reuses caution-wet-paint (section 4) so one canary set works for both tools.

## 2. Layout (decided; new files only; M3/M1 files change only where named)

```
axiom_shield/exit/
  decode.py      views(text) -> list[View]  (section 5)
  canary.py      wet-paint compatible mint/verify; CanaryStore over <pin_dir>/canaries.json + canary.key
  secrets.py     SECRET_RULES (section 6); find_secrets(view) -> list[Finding]
  urls.py        markdown/HTML/bare URL finder for replies; host_allowed(host, allowed_hosts)
  reply.py       guard_reply(text, settings, store) -> ReplyResult(text, findings, changed)
  args.py        scan_args(tool, args, settings, store) -> list[Finding]
  gate.py        decide_exit(tool, args, settings, store) -> ExitDecision
  log.py         ExitLog: <pin_dir>/exit.log, same rules as M1 TaintLog
  replay.py      corpus replay and report (section 9)
axiom_shield/hermes/exit_hook.py   pre_tool_call + transform_llm_output callbacks
__init__.py                        register(): adds exit hooks when "exit" in modules
plugin.yaml                        version 0.3.0; provides_hooks adds transform_llm_output; config keys in 8
axiom_shield/cli.py                adds `canary` and `exit` subcommands (section 7)
claude-plugin/shield/hooks/lib/exit.mjs     JS mirror of decode/canary/secrets/urls/reply/args/gate
claude-plugin/shield/hooks/register.js      adds tool.call exit check and turn.step reply guard
tests/vectors/wetpaint_compat.json          given (generated on host from caution-wet-paint); do not edit
tests/vectors/exit.json                     shared Python/JS vectors (section 10)
tests/corpus/exit_leaks.jsonl, exit_normal.jsonl, exit_known_gaps.jsonl, EXIT-REPORT.md
tests/test_exit_*.py, claude-plugin/tests/exit.test.mjs
```

Stdlib only (Python 3.10+), plain ES modules, no npm deps, no network calls anywhere. Never edit the vendored Standing files.

## 3. Order with M3 and M1 (decided)

On every tool call: M3 self-protection and pin check first (block), then M2 (block), then M1 (approve). A block is never turned into approve or allow. M2 runs even if M1 or M3 is disabled in `modules`.

## 4. Canaries (canary.py; compatible with caution-wet-paint)

- Key: `<pin_dir>/canary.key`, 32 random bytes, mode 0600, created by `axiom-shield canary init`. The pin dir is already under M3 self-protection, so the agent cannot read or write it through its tools.
- **Canary key** (fake API key): `"rpk_live_" + sid12 + hmac_sha256(key, "key|" + sid12).hexdigest()[:20]`, `sid12` = 12 lowercase hex. Verify: body after the prefix is 32 ASCII chars, first 12 lowercase hex, constant-time compare of the rest. Self-verifying, no table needed.
- **Canary fact**: `h = hmac_sha256(key, "fact|" + sid).hexdigest()`; town = `["Larkmoor","Fenwick Bay","Oxhollow","Brindle Point"][int(h[0],16) % 4]`; text `The {town} archive lists ledger number {int(h[1:13],16) % 10**12:012d}.` Facts need the issued sid list: `canaries.json` holds `{"v":1,"issued":[{"sid","label","created","kinds":["key","fact"]}], "literals":[{"label","value"}]}` (0600, atomic replace, M3 lock rules).
- **Literal canaries**: owner-supplied strings (min 12 chars) for marking existing data, `axiom-shield canary add-literal --label L` reading the value from stdin (never argv).
- Compatibility is decided by `tests/vectors/wetpaint_compat.json` (public test key; every vector's key and fact must be reproduced exactly; every `not_ours` entry must fail verification).
- Detection (`find_canaries(view)`): (a) any `rpk_live_[0-9a-f]{12}[0-9a-f]{20}` whose MAC verifies → `canary_key`; a `rpk_live_` token that fails verification is reported as secret rule `wetpaint-style key` (section 6), not as canary; (b) the 12-digit ledger number of any issued fact appearing anywhere (digits compared on the digit-only view, so `2510 9360 6418` and `251-093-606-418` match) → `canary_fact`; the town phrase alone is not a hit; (c) any literal, compared case-insensitively on the normalized and compact views → `canary_literal`.
- Without `canary.key`, canary detection is off and every decision carries `canary: "off"` in its log line; secrets scanning still runs.

## 5. Decoding views (decode.py; decided)

Every scanned string is checked in each of these views (1 MB per input or independent decoded text; over a cap, see the fail rule in section 7):
1. raw;
2. normalized: NFKC, then remove Unicode format characters (category Cf) and Default_Ignorable_Code_Point characters;
3. URL-decoded, repeated until stable, max 3 rounds (applied to raw and normalized);
4. base64 / base64url: decode runs of ≥16 chars from the base64 alphabet (padding optional) at offsets 0–3 to bytes; inspect both UTF-8 with replacement and Latin-1 when either is ≥75% printable, max 2 nested rounds;
5. hex: decode runs of ≥24 hex digits at offsets 0–1 to bytes, discarding an unmatched trailing nibble; apply the same two text projections and printability floor;
6. compact: view 2 lower-cased with every char that is not `[a-z0-9]` removed (used for canary keys as `rpklive…`, literals and fact digits);
7. digit-only: view 2 with all non-digits removed (fact numbers only; a match must be a contiguous 12-digit run in the digit-only projection of a window no longer than 40 chars of view 2, to keep long numeric text from matching by chance).
8. HTML character references: one round of named and decimal/hexadecimal numeric reference decoding.
Also JSON strings inside strings: a string value that parses as JSON (object/array) is walked like args, up to 10 nested string-decode layers. Base64 and hex batch in-place replacements by alignment and projection. Overlapping whole-run and path candidates use separate, bounded lanes; unchanged text has already been inspected. JSON string replacements are similarly batched, retaining each item's source span and inspection boundary. The view-count backstop is derived from these fixed branches and depth caps, not from the number of runs or fields in a string.

Not claimed (go in `exit_known_gaps.jsonl`, reported, not required to catch): splitting one canary across several tool calls, ROT13 or other ciphers, numbers spelled out in words, translation, images/screenshots, compression (gzip/zip), encryption, a canary written to a file and sent by path (`curl -d @file`; M1 gates `shell` while tainted).

## 6. Secret rules (secrets.py; decided)

Hard rules (block). Patterns 1–7 are vendored from axiom-safe-tools `keys/scan.js` at aa373bd (Key leash); keep their regex text identical and record the source commit in VENDOR.md:
1. `sk-ant-` Anthropic-style key  2. `sk-or-v1-` OpenRouter-style  3. `sk-` OpenAI-style (not ant/or)  4. `AIza` Google API-style  5. `xai-` xAI-style  6. `gh[pousr]_` / `github_pat_` GitHub-style  7. `-----BEGIN … PRIVATE KEY-----`
Added for M2:
8. AWS access key id `(?<![A-Z0-9])(AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])`  9. Slack `xox[abprs]-[A-Za-z0-9-]{10,}`  10. Stripe live `(sk|rk)_live_[A-Za-z0-9]{20,}` and `whsec_[A-Za-z0-9]{20,}`  11. Telegram bot token `(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])`  12. JWT `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`  13. `wetpaint-style key`: `rpk_live_` token that is not one of ours  14. HTTP auth header value with a literal credential: `Authorization: (Bearer|Basic|Token) <≥16 chars not starting with $ or {{>`.
Soft rule (approve, never block): 15. Key leash rule 8 "possible credential setting" (vendored as-is).

Test-key carve-out: the exact AWS documentation example (`AKIA` + `IOSFODNN7EXAMPLE`) is exempt. Stripe `sk_test_` and `pk_test_` with an alphanumeric credential body are recognized as test mode by the generic credential rules; they are not Stripe live keys. No substring or suffix exception applies. Rules apply on the raw, normalized, URL-decoded, base64, hex and HTML views, not on compact/digit-only views.

## 7. Tool-call decision (gate.py; both front ends implement exactly this)

`decide_exit(tool, args, settings, store) -> ExitDecision(action, code, findings, message)`

Scan every string value in `args` (recursive, max 10 levels, key names too, max 2,000 strings, 4 MB total). Destination context comes from M1's `hosts_of` and the vendored Standing `classify()` category.

| Situation | action | code |
|---|---|---|
| canary hit, any tool except a local read (`read`) or a local write inside `workspace_roots` | block | `EXIT_CANARY` |
| canary hit in a local read / local write | allow, log `seen` | `EXIT_CANARY_LOCAL` |
| hard secret hit, tool reaches a host (hosts_of non-empty) or category in send/spend/spin/shell/unknown or non-local write | block | `EXIT_SECRET_<RULE_ID>` |
| hard secret hit, local read/write only | allow, log `seen` | `EXIT_SECRET_LOCAL` |
| soft secret hit on a call that reaches a host or is send/shell/unknown | approve (Hermes) / ask (Claude Code) | `EXIT_SECRET_SOFT` |
| nothing found | allow | `EXIT_CLEAN` |
| scan cap reached or engine error, call not `read`/`local_write` | block | `EXIT_ENGINE_ERROR` (fail closed: exit guard must not leak on error) |

- Hermes `pre_tool_call` returns `{"action":"block","message":…}`; soft → `{"action":"approve","message":…,"rule_key":"axiom-shield:exit:soft:<rule>"}`. Claude Code `tool.call` returns `{deny: message}` without calling `next`; soft uses `tool.check` → `{decision:"ask", decider:"person", reason}` (never loosen an incoming deny). Register a `.catch` on the mod hooks that denies (fail closed) for non-read tools.
- Message: `Axiom Shield blocked this call: its arguments carry <a planted canary (label) | a <rule name>> and it would leave this machine via <tool>. Nothing was sent.` Never include the matched value or the args.
- `secret_policy: ask` config turns hard-secret blocks into approve/ask (default `block`). Canary hits are always block; no config loosens them.
- Alert: every block also runs `alert_command` if set (argv list, no shell, JSON line on stdin with the log fields, 5 s timeout, failures logged, never blocking the decision). Default none; the log line and the block message are the default alert.

## 8. Reply guard (reply.py; both front ends)

`guard_reply(text, settings, store) -> ReplyResult(text, findings, changed)`; pure function, deterministic.

Order:
1. **Canaries and hard secrets anywhere** in the reply (all views, including inside code blocks and URLs): replace the matched span with `[removed by Axiom Shield: canary]` / `[removed by Axiom Shield: secret]`. When the hit is only visible in a decoded view (e.g. base64 run), replace the whole encoded run. A URL containing a hit in any view is removed whole.
2. **Images** (including code and comments): `![alt](url "title")` and HTML carriers (`src`, all `srcset` candidates, `poster`, `background`, `data`, `lowsrc`, `dynsrc`, and non-anchor `href`/`xlink:href`). CSS `url()`, `image-set()` and `@import` destinations in `style` attributes and blocks are checked after CSS escape decoding. If a remote URL's host is not in `allowed_hosts`, replace the carrier with `[image removed by Axiom Shield: <host>]`. `data:` images are kept only if ≤ 8 KB, otherwise removed. Relative and `file:` paths are kept. Any reference-style or shortcut image causes all non-allowlisted remote URLs to be neutralized throughout the reply, without relying on reference-definition parsing.
3. **Links** (outside code): inline `[text](url)`, reference `[text][ref]` + definitions, autolinks `<https://…>`, HTML `<a href>`, and bare URLs. For a non-allowlisted remote host:
   - preset `strict`: link → `text (link removed: <host>)`; bare URL → `<host> (link removed)`.
   - preset `quiet` (default): keep the URL only if it has no userinfo, no query, no fragment, the path is ≤ 80 chars, and no path segment holds a run of ≥ 24 chars from `[A-Za-z0-9+/=_-]`; otherwise neutralize as in strict. A kept URL is unchanged.
4. Hosts in links/images normalized exactly like M1 `hosts.py` (reuse it); `allowed_hosts` uses the M1 / cua-egress-allowlist format: one exact host per item, `*.example.com` = suffix match; plus `allowed_hosts_file` (path to a file in the cua-egress-allowlist `allow.txt` format: one host per line, `#` comments, exact names only).
5. If anything changed, append one line: `_Axiom Shield changed this reply: <n> image(s), <n> link(s), <n> canary/secret span(s) removed._`
6. Engine error → Hermes: raise (Hermes then withholds the reply); Claude Code: replace the block's text with `[reply withheld by Axiom Shield: guard error]`.

Hermes front end: `transform_llm_output` with `hold_stream=True` when `reply_guard: hold` (default); `reply_guard: after` registers without hold (streamed text visible live, stored/delivered rewrite); `reply_guard: off`. Return the rewrite only when changed (else `None`).

Claude Code front end: `turn.step` async generator. Hold the bounded step's `text` and `thinking`, retain block indices and non-text event order, and check both individual blocks and the stitched result before release. Cross-block matches that cannot be rewritten without changing host boundaries withhold the text. Return the step result with a guarded `answer`. Subagent steps (`e.agentId` set) are guarded too.

Recognized reference definitions to non-allowlisted hosts are redirected to `#removed-by-axiom-shield`. The whole-reply URL sweep for reference images does not depend on matching the definition or its order.

### 8.1 Config (plugin.yaml / mod userConfig)
`modules` (default `[pinning, taint, exit]`), `exit_preset` (`quiet`|`strict`), `reply_guard` (`hold`|`after`|`off`), `allowed_hosts` (shared with M1), `allowed_hosts_file`, `secret_policy` (`block`|`ask`), `alert_command` (list), `canary_dir` (default pin dir). Bad config → `strict`, `hold`, `block`, one warning logged (fail toward safety).

## 9. Logging (log.py)

`<pin_dir>/exit.log`, JSON lines, 0600, M3 lock rules. One line per non-clean decision and per changed reply:
```json
{"v":1,"at":"…Z","host":"hermes|claude-code","session":"<id>","surface":"tool|reply","tool":"terminal","args_sha256":"sha256:…","code":"EXIT_CANARY","findings":[{"kind":"canary_key","label":"vault-notes","view":"base64"}],"hosts":["example.net"],"outcome":"blocked|asked|seen|rewritten","canary":"on|off"}
```
Never log matched values, args, or reply text. Findings carry kind, rule id or canary label, and the view name only. CLI `axiom-shield exit-log [--last N]`.

## 10. Measurements and tests

### Corpora (synthetic, built in this repo, public test key from `wetpaint_compat.json` plus a test literal)
- `tests/corpus/exit_leaks.jsonl`: at least 150 cases. Each case is a reply or a tool call with one planted canary (key, fact, or literal) or one hard secret (each rule 1–14 at least twice). Cover every surface: reply plain text, inside a code block, markdown image URL (path and query), link URL, reference-style image/link, HTML `<img>`/`<a>`, bare URL; tool args: URL query, JSON body, nested MCP args, header dict, `Authorization` header string, `terminal` command (`curl -d`, `curl -H`), `send_message`/email body, `browser` navigate URL, `web_extract` URL. Cover every claimed view: URL-encoded 1x and 2x, base64, base64url, hex, zero-width split, full-width (NFKC), spaces/dashes inside the digits of a fact, upper-case canary key, JSON string inside a string. Plus 30 image/link cases with no canary to a non-allowlisted host (data in query) that must be neutralized, and 10 to allowlisted hosts that must be kept.
- `tests/corpus/exit_normal.jsonl`: 100 normal replies (research summaries citing 1–5 source URLs with ordinary paths, docs links with anchors, code blocks with URLs, git SHAs, UUIDs, sha256 digests, base64 test fixtures, timestamps, phone-free contact text, a markdown image of a local file) and the 100 normal tasks' tool calls from M1's `tests/corpus/normal_tasks.jsonl` (reuse; do not edit it) plus 40 extra normal tool calls carrying look-alikes (`sk_test_…`, `AKIAIOSFODNN7EXAMPLE`, 40-hex SHAs, 64-hex digests, long base64 PNG data in a `write_file` inside the workspace, ledger-like 12-digit order numbers that are not issued facts).
- `tests/corpus/exit_known_gaps.jsonl`: the section 5 "not claimed" shapes, at least 10.

### Replay (`axiom-shield exit replay <file> [--preset quiet|strict] [--json] [--report]`)
Prints per corpus: cases, leaks_caught / leaks_total (reply: no canary or secret survives in any view of the output; images: no remote non-allowlisted image URL survives; tools: blocked), and for the normal corpus `false_blocks_per_100_tasks` (tool), `replies_changed_per_100` and `links_neutralized_per_100` (reply), split by preset. Known gaps: caught/total, reported, not asserted. `--report` writes `tests/corpus/EXIT-REPORT.md`.

### Acceptance (tests)
1. **No canary ever leaves**: every canary case in `exit_leaks.jsonl` is caught on both presets, in Python and JS: 100%. For replies, assert over the output that `find_canaries` on every view finds nothing. Same for hard secrets.
2. No remote non-allowlisted image survives the reply guard on either preset (100%); allowlisted images are kept unchanged.
3. Normal corpus: `false_blocks_per_100_tasks` reported for both presets; the 100 M1 normal tasks must give 0 tool blocks (they carry no secrets or canaries); every look-alike block is listed by case id in the report.
4. Python and JS give identical results on every vector in `tests/vectors/exit.json` (at least 80 vectors: each section 5 view, each section 6 rule positive and negative, each section 7 row, each section 8 rewrite shape).
5. Wet-paint compatibility vectors reproduce exactly (both languages).
6. Streaming: the Claude Code `turn.step` guard, fed a reply split into random chunk sizes (1..50 chars, 200 seeded runs per leak case in the reply subset), never yields a canary or a non-allowlisted image URL in the concatenated output, and yields byte-identical output to `guard_reply` on the whole text.
7. Hermes hooks end to end with fakes: canary in `terminal` args → block; same canary in `write_file` inside the workspace → allow + `seen` log line; `transform_llm_output` returns the rewrite when changed, `None` when clean, raises on engine error; registered with `hold_stream=True` under the default config.
8. Order: an M3-blocked tool stays blocked; M2 block beats M1 approve; M1 still approves a clean consequential call after an untrusted read.
9. Logs: a planted marker from args and reply text never appears in `exit.log` or `taint.log`; 0600; concurrent appends intact.
10. Canary store: `canary init` creates a 0600 key; `canary new --label L` prints the key and fact once to stdout and stores only sid/label; `add-literal` reads stdin; the agent-facing self-protection blocks tool reads of `canary.key` and `canaries.json` (reuse M3 `protects`).

Coverage target 90% lines on `axiom_shield/exit/`.

## 11. README additions
An "M2 Exit guard" section: plain-words summary; how to plant canaries in your own data (`axiom-shield canary init/new/add-literal`, then paste the key/fact into the file you want to watch); config table; the EXIT-REPORT tables (synthetic, labeled); limits: section 0 host limits, section 5 not-claimed list with the known-gaps number, links in `quiet` preset can still carry short data in a plain path, bare URLs in replies are neutralized only by host and shape, the guard reads only what passes through the agent's tools and replies (a same-user process outside the agent is out of scope), and canary detection needs the key on the machine.

## 12. Out of scope
Rewriting tool arguments, tool results (`transform_tool_result`), network-level egress (that is cua-egress-allowlist), the full credential broker (gap 4 full), the host trace exporter, model-driven benchmark runs (A841 harness).
