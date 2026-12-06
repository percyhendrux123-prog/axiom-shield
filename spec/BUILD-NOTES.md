# Build notes — axiom-shield

The spec is `spec/SPEC.md` (specification only, not dataset input). Build M3 tool pinning exactly as specified; where the spec says "decided", don't redesign it.

- Python 3.10+, stdlib only at runtime; pytest for tests. JS mod: plain ES modules, no npm dependencies, tests with `node --test`.
- Commit after every step. No remote; the maintainer pushes.
- Temp dirs from `tempfile.mkdtemp()`, realpath'd; close every file.
- No host paths, usernames, tokens or third-party names in any file. Contact email: axiom@deployaxiom.com.
- Hermes and Claude Code are not installed in the build sandbox: test the Hermes adapter and the mod through injected fakes, as the spec says.

## M1 taint gate (card A839)
- Spec: `spec/M1-TAINT-SPEC.md` (specification only). Build on branch `a839-m1-taint` (based on the M3 branch at 92c8129). M3 code and tests must keep passing.
- Never edit `axiom_shield/vendor/standing_policy.py` or `claude-plugin/shield/hooks/lib/vendor/standing-policy.mjs`; import and call them. `VENDOR.md` holds their hashes.
- Corpora are synthetic and written in this repo; no real sessions, names or addresses. Use example.com/.net/.org and RFC 5737 IPs.
- Commit after every step; run touched tests per step, the full suite once at the end.
