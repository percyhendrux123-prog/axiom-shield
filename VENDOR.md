# Vendored code

M1 (taint gate) reuses the action classifier from hermes-standing (MIT, Copyright (c) 2026 Deploy Axiom). The files are copied byte for byte and never edited here. A test checks each sha256 below; a mismatch fails CI. To update: copy the new upstream file unchanged, update the commit and hash here, rerun the suite.

| File here | Upstream file | Upstream commit | sha256 |
|---|---|---|---|
| `axiom_shield/vendor/standing_policy.py` | `standing/policy.py` | `16ca1ab` (github.com/percyhendrux123-prog/hermes-standing) | `9def70d710aaf1e32fb395ff236ab4dc4e38d555020ddbb1c38d5fe4455fce1b` |
| `claude-plugin/shield/hooks/lib/vendor/standing-policy.mjs` | `claude-plugin/standing/hooks/lib/policy.mjs` | `16ca1ab` | `ed8cc5d24f9ef96974dd5b17863975819d68cfe4e83c3537f819e780adc11a49` |

Axiom Shield calls `classify()` from these files and adds its own layer on top (taint sources, network hosts). It does not change how Standing classifies a call.
