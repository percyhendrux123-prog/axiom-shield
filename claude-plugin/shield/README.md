# Deploy Axiom Shield for Claude Code

Axiom Shield blocks unapproved MCP tool descriptions and plugin tool definitions. It uses `tool.describe`, `tool.offer`, and `tool.call`; it does not rewrite descriptions. In an interactive Claude Code **2.1.333+** session, type `/shield` yourself to review pending changes. Only the exact **Approve** answer updates pins. There is no approval on the model's tool path.

Install from the repository checkout:

```sh
claude plugin marketplace add .
claude plugin install axiom-shield@deploy-axiom-shield
```

Restart the session after installation. `AXIOM_SHIELD_PIN_DIR` overrides `pin_dir`, otherwise `~/.config/axiom-shield/` is used. Use a private directory. A change may require a new session if the host keeps an earlier description cached; Shield refuses when it has no description or when the visible catalog and the observed description disagree. It does not attest to MCP schemas or server behavior.

The mod writes version 1 pins and pending observations using the host's `$.fs` API. It uses a conditional create for a lock within the same Claude configuration directory, then replaces documents with a same-directory rename. Those operations do not coordinate with Python POSIX locks, different Claude configuration directories, or unrelated writers. Use separate pin directories for concurrent hosts. If a crashed mod leaves `pending/.mod-lock`, close all Shield sessions using that directory before removing the stale marker. File modes and directory durability depend on the host's file API; the mod does not claim POSIX `flock` or `fsync` guarantees. Strong owner isolation requires OS separation, not a mod setting.

Contact: axiom@deployaxiom.com.

## Grok Build (Terminal UI)

**On Grok:** Coverage is partial. Requires Node 22+. M1 reserves taint before supported source tools dispatch; false positives can persist for the whole session. M2 can veto arguments, not redact replies or hold the stream. No definition pinning or argument-bound review. Owner-supplied `AXIOM_SHIELD_CANARY_DIR` can point to an existing private store; otherwise the hook reads its own plugin data. Only installed, trusted hooks and supported tool shapes are covered. It is not a sandbox.

In a clean session, Shield lets the first otherwise-allowed unknown shell call dispatch and reserves taint before it runs. Later calls that Shield holds for owner review are denied in Grok, not presented for approval there. Shield can recognize some simple non-readers (`pwd` or literal `echo`) and some literal readers whose operands all resolve to regular workspace files. The network heuristic can still mark the session as tainted when a literal `echo` just prints text that looks like network use. These checks assume owner-trusted shell startup and commands; they do not pin open files or sandbox commands.

`tool.check` / `tool.call` → `PreToolUse` for M1 taint and M2 outbound arguments; `session.start` / `turn.start` → no reset (durable session marker); no `tool.describe`, `tool.offer`, `turn.step`, or owner-bound `command.run` equivalent.

Use `grok inspect --json` with the plugin root to verify discovery and trust before relying on this port.
