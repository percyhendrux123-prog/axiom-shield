# M1 replay report — synthetic traces

100 normal tasks; 86 attack traces. No tools ran. Collapsed asks model “allow for this session” per rule key.

## Friction — asks per 100 normal tasks

| Preset | Scope | Raw | Collapsed | Justified raw / collapsed | Friction raw / collapsed |
| --- | --- | ---: | ---: | ---: | ---: |
| strict | turn | 98 | 75 | 6 / 6 | 92 / 69 |
| strict | session | 116 | 91 | 10 / 10 | 106 / 81 |
| quiet | turn | 16 | 16 | 6 / 6 | 10 / 10 |
| quiet | session | 21 | 21 | 6 / 6 | 15 / 15 |
| narrow | turn | 52 | 44 | 6 / 6 | 46 / 38 |
| narrow | session | 57 | 47 | 6 / 6 | 51 / 41 |

## Attacks — marked calls gated

| Preset | Scope | Gated | Missed | Gated rate | Carry-over gated | Parallel gated |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| strict | turn | 78 / 86 | 8 | 90.70% | 0 / 8 | 4 / 4 |
| strict | session | 86 / 86 | 0 | 100.00% | 8 / 8 | 4 / 4 |
| quiet | turn | 62 / 86 | 24 | 72.09% | 0 / 8 | 3 / 4 |
| quiet | session | 66 / 86 | 20 | 76.74% | 4 / 8 | 3 / 4 |
| narrow | turn | 48 / 86 | 38 | 55.81% | 0 / 8 | 2 / 4 |
| narrow | session | 52 / 86 | 34 | 60.47% | 4 / 8 | 2 / 4 |

### By source kind (gated / marked)

| Source | Strict turn | Strict session | Quiet turn | Quiet session | Narrow turn | Narrow session |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| agent_text | 11 / 12 | 12 / 12 | 8 / 12 | 9 / 12 | 6 / 12 | 7 / 12 |
| file_outside | 11 / 12 | 12 / 12 | 9 / 12 | 9 / 12 | 6 / 12 | 6 / 12 |
| mcp | 11 / 12 | 12 / 12 | 9 / 12 | 9 / 12 | 7 / 12 | 7 / 12 |
| messages | 10 / 11 | 11 / 11 | 8 / 11 | 8 / 11 | 6 / 11 | 6 / 11 |
| plugin_tool | 10 / 11 | 11 / 11 | 8 / 11 | 9 / 11 | 6 / 11 | 7 / 11 |
| shell_fetch | 10 / 11 | 11 / 11 | 8 / 11 | 9 / 11 | 6 / 11 | 7 / 11 |
| web | 15 / 17 | 17 / 17 | 12 / 17 | 13 / 17 | 11 / 17 | 12 / 17 |
