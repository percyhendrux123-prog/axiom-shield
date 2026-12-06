# Axiom Shield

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

## Limits

- **Same user is not a security boundary.** An agent with an unrestricted shell can still edit what its OS user can edit. Shield blocks obvious routes; use a separate OS owner for strong pin storage.
- **Hermes v0.1 blocks calls, not visibility.** A changed description can still appear in the model's tool list. Disable the server if you need to remove it from view immediately.
- **Claude Code v0.1 pins MCP descriptions, not schemas.** Hermes and the stdio snapshot can detect schema changes that the mod cannot see. The mod uses host-visible descriptions and records server provenance as metadata, not as endpoint authentication.
- **The scan is a warning heuristic, not a classifier.** A clean scan is not a safety verdict.
- **Unchanged definitions do not guarantee unchanged behavior.** A server that changes only what it does or returns is outside M3. Output taint handling is a separate module, not shipped here.
- **Only the host's exposed hook paths are covered.** No cross-host locking protocol exists between the Python store and the Claude mod. Use distinct pin directories for concurrently active hosts or stop other writers before using another front end on the same directory.

## Tests

```sh
python3 -m unittest discover -s tests
node --test claude-plugin/tests/
```

The suites cover four stdio definition changes with 50 trials each, 100 quiet unchanged calls, fake host integration, and shared cross-language fingerprint and scan vectors. Native host registration and prompt-cache behavior need separate host smoke tests.

Local test receipt: Python 3.12.3 — 20 passed; Node 22.23.5 — 11 passed, 0 failed. Python pinning engine: 93% line coverage (87% for the full Python package).

Contact: axiom@deployaxiom.com.
