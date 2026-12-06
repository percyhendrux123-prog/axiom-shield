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
