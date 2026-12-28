# Changelog

## 0.3.1

- Hermes: when the host isn't holding the reply (`reply_guard: after`, or no `hold_stream`), a reply Shield can't check, or can't check within 20 seconds, is replaced by a notice. The original used to go out.
- `axiom_shield.__version__` matches the release.
- Known limits: loading, plugins that rewrite calls, and scripts.
- CI also runs on macOS.

## 0.3.0

- M2 exit guard. First version with all three modules.
