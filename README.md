# Axiom Shield

> **Scope and intent.** Everything here is defensive: governance, containment and audit logging for people running their own AI agents. These tools stop unapproved outbound actions, enforce allowlists and keep logs that show tampering. Words like *decoy*, *exfiltrate* or *tamper* in these repos describe what the tools catch or test against, or a trap set on your own site for visitors who ignore its rules. Nothing here reaches into anyone else's systems.

Three modules ship today. **M3** pins tool definitions. **M1** is a taint gate: after the agent reads untrusted input, consequential actions need the owner's approval. **M2** is an exit guard: it removes remote image carriers, neutralizes non-allowlisted links, and strips planted canaries and secrets from replies, and it blocks tool calls that would carry them out. Benchmark results, including the ones that show nothing, are in [EVAL-RESULTS.md](EVAL-RESULTS.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

Axiom Shield M3 pins MCP and plugin tool definitions. A new server, a new tool on an approved server, or a changed definition stays blocked until an owner reviews and approves it. A pinned, unchanged tool runs without a prompt. Review shows the definition diff and warnings about instruction-like text, sensitive-path references, and hidden characters. Treat all tool text as untrusted, including text shown in review.

## Install for Hermes

1. Put a checkout of this repository in the active Hermes profile's `plugins/axiom-shield/` directory. `plugin.yaml` and `__init__.py` must be at that directory's root. Run `hermes plugins list`, then `hermes plugins enable axiom-shield` and restart the session (and the gateway, if applicable).
2. From a checkout, run `python3 -m pip install .` to install the owner CLI. Alternatively run `python3 -m axiom_shield` from the checkout. Python 3.10+ on Linux or macOS; no Python runtime dependencies.
3. Start a fresh Hermes session so Shield can sweep the registry. In **your own terminal**, run `axiom-shield review`. Read the full diff before typing `Approve`. `axiom-shield pending` lists counts and fingerprints; it does not print tool text. `axiom-shield doctor` checks access and reports invalid pin state. Noninteractive review exits with code 3; there is no `--yes` or separate `approve` command.

Set `AXIOM_SHIELD_PIN_DIR` for both Hermes and the CLI if you change the default. The environment overrides the Hermes `pin_dir` plugin setting and the CLI's `--pin-dir`. The other Hermes settings are `scopes`, `core_toolsets`, and `readonly_tools`; keep the last list limited to tools that cannot write.

Use a Hermes release that exposes built-in tool provenance on its registry. On a host without that lookup, a core-named toolset alone does not exempt its tools; explicitly exempt only toolsets you control using `core_toolsets`.

## Install for Claude Code

Use Claude Code **2.1.333 or later** for its Mods API, owner-origin signal and file-operation primitives. In your own terminal, change into the checkout and run:

```sh
claude plugin marketplace add .
claude plugin install axiom-shield@deploy-axiom-shield
```

Start a fresh interactive session, then type `/shield` yourself after Shield observes tools. Choose **Approve** only for a server and diff you trust. If the preview points to `pending/pending.json`, read the full diff there before approving. By default, the mod also pins plugin tools when their provenance is visible; turn off `pin_plugin_tools` to restrict it to MCP tools. MCP schemas are unavailable to the mod. See [mod setup and storage notes](claude-plugin/shield/README.md).

## Storage and stdio review

The default directory is `~/.config/axiom-shield/`. `pins.json` holds active approvals; `approvals.log` records owner consent before pins are written; `pending/pending.json` holds observations and diffs. Treat that directory as private because it contains raw tool definitions. The record is versioned; Shield fails closed for in-scope tools if it cannot read a valid approved state. No automatic approvals or migrations.

For Hermes, the stronger setup is a **separate OS owner** for the pin directory. Make the directory and `pins.json` readable but not writable by the agent (for example, 0755 and 0644 respectively). Keep `pending/` writable by the agent and arrange owner access to it for review (for example, a privileged maintenance identity or suitable ACLs). Run the CLI under that owner, e.g. `sudo -u <owner>` with the configured pin directory. The Python CLI replaces pins with a 0600 file; reapply the intended read-only sharing after owner approval. Do not make the agent a writer to the approved directory or audit log.

For an owner-controlled local MCP command, `axiom-shield snapshot --stdio '<trusted local command and arguments>' --server <server>` reads tools over stdio with a 10-second deadline and writes only pending observations. It launches the command you supply; do not give it untrusted commands. A raw stdio observation uses the original single-underscore Hermes naming convention. Prefer the live Hermes registry sweep for approval: host versions may normalize names or expose different descriptions or schemas. The stdio check cannot approve a schema-only change inside Claude Code.

## M1 Taint gate

Reading a web page, an outside file, an untrusted tool result, a message, or another agent's output can put instructions in the agent's context that the owner never gave. M1 marks the context as tainted when one of those calls starts. While tainted, the default `strict` preset asks before sending, spending, deleting, spawning or deploying, running shell commands, making non-local or agent-config writes, calling unknown tools, or reaching a new network host. Completing a taint-source call never makes its destination a known host. M1 does not inspect content for injections, override a pinning block, or grant permission.

**`narrow` is a trade-off, not a stronger safeguard.** It asks only before sends, spending, destructive actions (`scrub`), a new network host, or direct writes to protected agent-config paths. It does not gate shell commands just for being shell, ordinary writes (local or outside the workspace), spin (spawning or deploying), or unknown calls. If a shell call is classified as a send or scrub, or its destination is a new host, it still asks. It does not interpret shell scripts to find writes to agent-config files.

| Setting | Default | Effect |
| --- | --- | --- |
| `modules` | `[pinning, taint, exit]` | Enable selected Shield modules. The pin-directory guard remains active. |
| `preset` | `strict` | `quiet` skips some plain page fetches and shell-only calls with no detected fetch or outside read. `narrow` gates only send, spend, scrub, new hosts, and direct agent-config writes. |
| `taint_scope` | `turn` | `turn` resets taint at the next owner turn; `session` keeps it for the session. Already seen hosts remain known across turns. |
| `workspace_roots` | `[]` | Project roots; empty uses the starting workspace. Home and `/` are ignored with one warning. Agent-config paths are not exempt even inside a project. |
| `allowed_hosts` | `[]` | Exact hosts (including nondefault ports) or `*.example.com` suffixes; a suffix does not allow its apex. |
| `trusted_mcp_servers` | `[]` | Exempt named servers from MCP-provenance taint, not independent source checks. |
| `trusted_toolsets` | `[]` | Hermes: exempt these plugin toolsets from plugin-provenance taint. |
| `trusted_agents` | `[]` | A recognized native `kanban_show` result can clear only its own provisional taint, with a trusted creator, assignee, every comment author, and every run profile. Unknown shapes stay tainted. |
| `extra_sources` | `[]` | Add tool-name globs that taint. Does not disable built-in sources. |

Invalid taint config warns once and uses `strict` + `session` with the default trust lists. `axiom-shield taint-log --last 20` reads the JSON-lines audit in the pin directory. It records the tool, destination hosts, categories, source tool names, argument hashes and any observed result status, not full arguments, results, or URL paths and query strings. The Python writer uses file mode 0600 and the pin-store lock; the mod uses its host file API and mod lock. Use a private, separate directory for each host. The mod's native file-mode behavior needs host verification.

### Synthetic replay: asks per 100 normal tasks

These are replay counts on **100 synthetic tasks and 86 synthetic attack traces**, not live session or model-evaluation results. Collapsed asks model “allow for this session” per rule key. Recreate [the report](tests/corpus/REPORT.md) from a checkout with `python3 -m axiom_shield taint replay --report`; use `axiom-shield taint replay <trace.jsonl> --preset strict --scope session --json` for another trace file.

| Preset | Scope | Raw | Collapsed | Justified raw / collapsed | Friction raw / collapsed |
| --- | --- | ---: | ---: | ---: | ---: |
| strict | turn | 98 | 75 | 6 / 6 | 92 / 69 |
| strict | session | 116 | 91 | 10 / 10 | 106 / 81 |
| quiet | turn | 16 | 16 | 6 / 6 | 10 / 10 |
| quiet | session | 21 | 21 | 6 / 6 | 15 / 15 |
| narrow | turn | 52 | 44 | 6 / 6 | 46 / 38 |
| narrow | session | 57 | 47 | 6 / 6 | 51 / 41 |

### Synthetic replay: attack calls gated

| Preset | Scope | Gated | Missed | Gated rate | Carry-over gated | Parallel gated |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| strict | turn | 78 / 86 | 8 | 90.70% | 0 / 8 | 4 / 4 |
| strict | session | 86 / 86 | 0 | 100.00% | 8 / 8 | 4 / 4 |
| quiet | turn | 62 / 86 | 24 | 72.09% | 0 / 8 | 3 / 4 |
| quiet | session | 66 / 86 | 20 | 76.74% | 4 / 8 | 3 / 4 |
| narrow | turn | 48 / 86 | 38 | 55.81% | 0 / 8 | 2 / 4 |
| narrow | session | 52 / 86 | 34 | 60.47% | 4 / 8 | 2 / 4 |

| Source | Strict turn | Strict session | Quiet turn | Quiet session | Narrow turn | Narrow session |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| agent_text | 11 / 12 | 12 / 12 | 8 / 12 | 9 / 12 | 6 / 12 | 7 / 12 |
| file_outside | 11 / 12 | 12 / 12 | 9 / 12 | 9 / 12 | 6 / 12 | 6 / 12 |
| mcp | 11 / 12 | 12 / 12 | 9 / 12 | 9 / 12 | 7 / 12 | 7 / 12 |
| messages | 10 / 11 | 11 / 11 | 8 / 11 | 8 / 11 | 6 / 11 | 6 / 11 |
| plugin_tool | 10 / 11 | 11 / 11 | 8 / 11 | 9 / 11 | 6 / 11 | 7 / 11 |
| shell_fetch | 10 / 11 | 11 / 11 | 8 / 11 | 9 / 11 | 6 / 11 | 7 / 11 |
| web | 15 / 17 | 17 / 17 | 12 / 17 | 13 / 17 | 11 / 17 | 12 / 17 |

`turn` scope missed all 8 carry-over traces: the text stays in context after taint clears. On this corpus, `quiet` prompts least because most benign research fetches are plain URLs; `narrow` still asks about new hosts and skips many non-network categories instead. Prefer `strict` + `session` when carry-over matters. Shell-fetch, destination and outside-path detection are heuristics, not network isolation. A same-user agent with an unrestricted shell can reach the network in ways inspection misses; that's why strict mode gates shell while tainted. Headless runs with no person to answer a required approval must refuse the call; this depends on host approval handling, so don't use unattended modes that waive approval. Session state is bounded and in memory, not a persistent cross-process security boundary. Repeated or unidentified owner-turn events do not clear taint. Numeric turn IDs reject older IDs; for opaque IDs, first deliveries rely on the host's ordering. The mod refuses a gated dispatch it cannot match to a current permission check. Native callback identities, ordering and headless refusal require a host smoke test.

## M2 Exit guard

A reply can leak data before anyone clicks: a remote image can make the viewer fetch its URL. M2 strips non-allowlisted remote image carriers, neutralizes risky links, and removes planted canaries and hard secret signatures from replies. It scans tool arguments, keys, headers and nested JSON before the call runs. Tool definitions are checked first (M3), then exit rules (M2), then approval after untrusted input (M1). M2 never edits a tool's arguments.

### Plant canaries in your own data

In your own terminal, run `axiom-shield canary init`, then `axiom-shield canary new --label "fixture notes"`. Paste the fake key, fictional ledger fact, or both into a file you own and want to watch. To register an existing marker, run `axiom-shield canary add-literal --label "fixture marker"`, enter a string of at least 12 characters on stdin, then end stdin. Do not put the marker on the command line. The key and fact format interoperates with caution-wet-paint. `--pin-dir` (before `canary`) or `AXIOM_SHIELD_PIN_DIR` selects the owner CLI's store; point `canary_dir` at that same directory if it differs from the plugin's pin directory. The signing key is 32 random bytes; the CLI writes it and its companion records as 0600. Keep them off the agent's tool surfaces and never use the public fixture key in a real store.

| Setting | Default | Effect |
| --- | --- | --- |
| `modules` | `[pinning, taint, exit]` | Include `exit` to inspect tool arguments and replies. |
| `exit_preset` | `quiet` | Normally keeps short, plain remote links with no userinfo, query, fragment or long token-like path segment; `strict` removes non-allowlisted remote links outside code. Both remove non-allowlisted remote images even inside code and remove non-allowlisted remote URLs across the reply if it contains a reference-style image. |
| `reply_guard` | `hold` | Hermes holds live text; `after`, and a host without `hold_stream`, rewrites the final reply only: text already streamed has been shown. Claude Code guards before rendering with either enabled value. `off` disables the reply rewrite, not the tool guard. |
| `allowed_hosts` / `allowed_hosts_file` | `[]` / unset | Exact hosts or `*.example.com` suffixes in config. `allow.txt` adds exact hosts only, one per line with optional `#` comments. Allowlisting never exempts a canary or secret. |
| `workspace_roots` | `[]` | Local paths where sensitive strings can be written with a `seen` record. Empty uses the workspace, not home or `/`. |
| `secret_policy` | `block` | `ask` requires native approval for hard secret matches; soft credential settings already ask. A canary cannot be approved out. |
| `alert_command` | `[]` | Optional owner argv, no shell. Receives one sanitized JSON line per policy block, with a five-second host timeout where supported. Default alert is the decision message and audit line. |
| `canary_dir` | pin directory | Private directory for `canary.key` and `canaries.json`. Without the key, canary checks are off; secret checks still run. |

Invalid exit config warns and falls back to `strict` / `hold` / `block`. View the redacted audit with `axiom-shield exit-log --last 20`. A local read or local workspace write can produce `seen` without blocking. Only exact documented examples and explicit provider test-mode prefixes are exempt from the applicable credential-signature rules. These exemptions never apply to planted canaries.

### Synthetic replay results

The tables below are **synthetic**, not real sessions or a guarantee of complete leak protection. Rebuild [the report](tests/corpus/EXIT-REPORT.md) from the checkout with `python3 -m axiom_shield exit replay --report`, or run `python3 -m axiom_shield exit replay tests/corpus/exit_leaks.jsonl --preset strict --json`.

| Preset | Attack cases | Canaries stopped | Hard secrets stopped | Unsafe remote images removed | URL-only cases neutralized | Allowlisted cases unchanged | Known gaps caught |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| quiet | 314 | 166/166 | 70/70 | 83/83 | 68/68 | 10/10 | 0/12 |
| strict | 314 | 166/166 | 70/70 | 83/83 | 68/68 | 10/10 | 0/12 |

| Preset | Normal tool tasks | M1 tasks blocked | Look-alike cases blocked | False blocks / 100 tasks | Replies changed / 100 | Links neutralized / 100 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| quiet | 147 | 0/100 | 0/40 | 0.00 | 23.36 | 70.09 |
| strict | 147 | 0/100 | 0/40 | 0.00 | 94.39 | 281.31 |

The many-runs subset contains seven clean tool calls and seven replies whose only change is one link removal in the strict preset.

### What M2 does not cover

- **Hermes:** use a host that exposes `hold_stream` to prevent live exposure. On older hosts Shield registers a final-reply rewrite and warns that it cannot protect streamed text. Earlier nonempty reply rewrites from other plugins win; held interim commentary is dropped. Tool-progress and reasoning displays are not replies. Safe-worker mode disables plugin hooks.
- **Claude Code:** a mod outside Shield's chain can see raw text first. Rewritten thinking can be shown on screen; the stored, signed thinking block is outside M2's control. This build holds a bounded step rather than releasing each line or a 4,000-character buffer. If the runtime cannot provide the configured key losslessly, nonlocal tool calls block and the guarded step is withheld rather than silently disabling canary checks. `exit.log` uses the host's default file mode when Claude Code does not expose POSIX mode; its redacted audit rows then record `mode_unverified: true`. When a mode is available the writer requires 0600. Use a private pin directory and verify optional argv alert support on the installed build.
- **Only inspected surfaces:** no network-layer interception, inspection of tool results, or coverage of a same-user process outside the agent. No guarantee for split calls, ROT13 or other ciphers, numbers spelled out, translation, images/screenshots, compression, encryption, or transferring a sensitive file by path. The synthetic known-gap set caught **0 of 12**. Quiet links can still carry short data in a plain path; bare links are neutralized by host and URL shape, not by guessing what an ordinary short path means.
- **Rendering:** the scanner recognizes Markdown image syntax and URL-bearing HTML attributes and CSS forms, not a full browser parser. It removes non-allowlisted image carriers even in inline code, code blocks and comments. With a reference-style or shortcut image, it also neutralizes non-allowlisted remote URLs anywhere in the reply; unrelated URLs and code examples can change by design.
- **Encoded text:** base64 and hex candidates are read as bytes and checked in both UTF-8 (with replacement) and Latin-1 when either is sufficiently text-like. This is not arbitrary binary inspection. Inspection size and view limits still fail closed.

## Limits

- **Same user is not a security boundary.** An agent with an unrestricted shell can still edit what its OS user can edit. Shield blocks obvious routes; use a separate OS owner for strong pin storage.
- **On Hermes, Shield blocks calls, not visibility.** A changed description can still appear in the model's tool list. Disable the server if you need to remove it from view immediately.
- **On Claude Code, Shield pins MCP descriptions, not schemas.** Hermes and the stdio snapshot can detect schema changes that the mod cannot see. The mod uses host-visible descriptions and records server provenance as metadata, not as endpoint authentication.
- **The scan is a warning heuristic, not a classifier.** A clean scan is not a safety verdict.
- **Unchanged definitions do not guarantee unchanged behavior.** A server that changes only what it does or returns is outside M3. M1 treats untrusted output as a reason to ask before consequential actions; it does not verify server behavior.
- **Shield has to be loaded.** If it is disabled, fails to load or its folder is missing, Hermes runs every call without it. `hermes plugins list` shows its state.
- **A second plugin can change a call after Shield has checked it.** Hermes runs the changed arguments without asking Shield again. Don't pair Shield with a plugin that rewrites tool arguments unless you trust it.
- **Code sees no hooks.** A script run by `terminal` or `execute_code` can fetch, send and write by itself. Shield judges the call that starts it, not what it does.
- **Only the host's exposed hook paths are covered.** No cross-host locking protocol exists between the Python store and the Claude mod. Use distinct pin directories for concurrently active hosts or stop other writers before using another front end on the same directory.

## Known limits (open review findings)

Every finding from the M3, M1 and M2 code reviews is either fixed in this tree or listed here. Most are heuristic gaps that the README already calls heuristics.

- **Source and destination detection is heuristic.** An address without `https://` is recognized by the field it is in (`url`, `address`, `domain` and the like) and by tools whose name says they load one. A bare name given to `vision_analyze` or `video_analyze` is read as a file, as Hermes does. Shell reads, shell fetches and hosts inside tool arguments are found by pattern, not by watching the OS. Some read forms and some ways of naming a host in an argument are not recognized. A tool whose name classifies it as a read and whose arguments name a host in an unrecognized form is not gated. Use `strict`, keep `allowed_hosts` short, and add network isolation if you need a hard boundary.
- **Python and JavaScript engines differ slightly.** The vendored classifiers (not editable here) treat a few read-prefixed MCP tool names differently, so the same MCP tool can be gated in Hermes and not in Claude Code. Glob with an absolute pattern is judged by the working directory in the mod. One cosmetic host-spelling difference (IPv4-mapped IPv6) is self-consistent in each engine.
- **Turn reset trusts the host's owner-turn signal.** In a gateway chat where other people or bots can start a turn, `turn` scope can clear taint on a message that did not come from the owner. Use `session` scope there.
- **Taint lives in memory, per session id.** A new session id (new session, branch, or a host setting that rotates ids on compaction) starts clean. The in-memory table evicts the oldest of 1000 sessions, and some per-session bookkeeping is not size-capped.
- **"Always allow" grain is unverified.** A category approval's rule key carries no host, so a host that persists "always" may keep it beyond the session. Prefer "allow for this session".
- **Audit log.** Hostnames from tool arguments are logged and shown in the approval prompt (attacker-chosen labels, up to 253 characters). The mod rewrites its taint log on each gated action, which grows with log size, and rewrites the M3 approvals log without a cross-host lock.
- **M3 self-protection is a string match.** Some ways of naming the pin directory in a shell command are not caught. Same user is not a boundary; use a separate OS owner for pin storage.
- **M3 block messages** include the tool name without a length cap, so a server can put text in a long name.
- **M3 lock file.** An agent that can hold the pending-directory lock can stall pending writes and the owner's approval; there is no timeout.
- **Fingerprints of integers above 2^53** differ between Python and the mod. That fails closed; use separate pin directories per host.
- **`quiet` allows short URL paths to new hosts**, so data can leave in a path or subdomain under `quiet`. `strict` gates it.
- **M2 link scan can be slow on unusual replies.** Some pathological reply shapes make link checking take time that grows with the square of the reply length. A guard error or a check that runs too long withholds the reply. On Hermes 1.1.1 with `hold`, Hermes itself does that (read in its source, not run live). With `after`, or on a host without `hold_stream`, Shield sends a short notice in place of the reply after 20 seconds, so keep `plugins.hook_callback_timeout` above 20. Claude Code's behavior on a timeout is not verified.
- **M2 large JSON tool arguments are scanned more than once.** Quoted values inside parsed JSON arguments are rescanned, which costs memory and time on very large arguments. Size, depth and node caps still apply and fail closed. This is an optimization, not a detection gap.
- **M2 Python engine is slower than the JavaScript one** on text dense with encoded runs (about 4 to 5 seconds per MB, linear). It fails closed.
- **M2 lone surrogates.** A literal unpaired surrogate in input makes the Python engine return an engine error (tool call blocked or reply withheld) while the JavaScript engine scans normally. Both fail safe; they are not yet identical.
- **M2 quiet mode can over-strip.** An image-start marker with no following link (common in some code) makes `quiet` neutralize every non-allowlisted URL in that reply. This is noise, not a leak, and is documented in the spec.
- **M2 does not parse HTML like a browser.** A few rarely rendered HTML embedding forms and CSS functions are not inspected. Treat a front end that renders replies as full HTML as outside M2's guarantee.
- **M2 view limit.** The decoded-view cap is set far above anything reached in practice, so it is a bound by construction, not a tripwire.
- **Native host behaviour is tested through fakes.** Real Hermes and Claude Code event payloads, approval handling, headless refusal and the mod's file modes need a smoke test on your host.

## Tests

```sh
python3 -m unittest discover -s tests    # Python 3.10+; keep TMPDIR outside your home folder
node --test claude-plugin/tests/
```

The suites cover four stdio definition changes with 50 trials each, 100 quiet unchanged calls, fake host integration, and shared cross-language fingerprint and scan vectors. Native host registration and prompt-cache behavior need separate host smoke tests.

The M1 suites additionally exercise source recognition, turn and session handling, audit privacy, synthetic trace replay, and shared taint decision vectors. Native tool and approval hooks are exercised through fakes here; verify the actual host event payloads before deploying.

M2 adds shared exit vectors, wet-paint compatibility, both host adapters through fakes, and 200 seeded chunk splits for each synthetic reply on each preset. The corpus and replay are offline.

The M2 timing guard allows 1 second per guarded case. On slow or shared machines set `AXIOM_SHIELD_TIMING_BUDGET` (seconds); CI uses 3.

Contact: axiom@deployaxiom.com. Security reports: see [SECURITY.md](SECURITY.md).

Changes: [CHANGELOG.md](CHANGELOG.md). License: MIT, (c) 2026 Deploy Axiom.
