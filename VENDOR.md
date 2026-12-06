# Vendored code

M1 (taint gate) reuses the action classifier from hermes-standing (MIT, Copyright (c) 2026 Deploy Axiom). The files are copied byte for byte and never edited here. A test checks each sha256 below; a mismatch fails CI. To update: copy the new upstream file unchanged, update the commit and hash here, rerun the suite.

| File here | Upstream file | Upstream commit | sha256 |
|---|---|---|---|
| `axiom_shield/vendor/standing_policy.py` | `standing/policy.py` | `16ca1ab` (github.com/percyhendrux123-prog/hermes-standing) | `9def70d710aaf1e32fb395ff236ab4dc4e38d555020ddbb1c38d5fe4455fce1b` |
| `claude-plugin/shield/hooks/lib/vendor/standing-policy.mjs` | `claude-plugin/standing/hooks/lib/policy.mjs` | `16ca1ab` | `ed8cc5d24f9ef96974dd5b17863975819d68cfe4e83c3537f819e780adc11a49` |

Axiom Shield calls `classify()` from these files and adds its own layer on top (taint sources, network hosts). It does not change how Standing classifies a call.

M2 ports eight regexes without changing their pattern text or case-sensitivity from Key Leash (`keys/scan.js`, axiom-safe-tools @ `aa373bd`, MIT; staged source: `spec/vendor-src/keyleash-rules.js`). The M2-specific rules are not vendored.

- `axiom_shield/vendor/keyleash_rules.py` — sha256 `43410aaff4cafd3961683e69ecbc3e4f39dc1812a0ea83008dd0c279029bd849`
- `claude-plugin/shield/hooks/lib/vendor/keyleash-rules.mjs` — sha256 `32209b565739deb3fc6f1e751cedd4c15b0159df447c1b550d61446f73a915df`
