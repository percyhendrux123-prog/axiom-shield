# Build notes — axiom-shield

The spec is `spec/SPEC.md` (specification only, not dataset input). Build M3 tool pinning exactly as specified; where the spec says "decided", don't redesign it.

- Python 3.10+, stdlib only at runtime; pytest for tests. JS mod: plain ES modules, no npm dependencies, tests with `node --test`.
- Commit after every step. No remote; the maintainer pushes.
- Temp dirs from `tempfile.mkdtemp()`, realpath'd; close every file.
- No host paths, usernames, tokens or third-party names in any file. Contact email: axiom@deployaxiom.com.
- Hermes and Claude Code are not installed in the build sandbox: test the Hermes adapter and the mod through injected fakes, as the spec says.
