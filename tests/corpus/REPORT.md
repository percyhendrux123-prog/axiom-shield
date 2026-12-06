# M1 replay report — synthetic traces

100 normal tasks; 82 attack traces. No tools ran. Collapsed asks model “allow for this session” per rule key.

## Friction — asks per 100 normal tasks

| Preset | Scope | Raw | Collapsed | Justified raw / collapsed | Friction raw / collapsed |
| --- | --- | ---: | ---: | ---: | ---: |
| strict | turn | 90 | 75 | 6 / 6 | 84 / 69 |
| strict | session | 106 | 91 | 10 / 10 | 96 / 81 |
| quiet | turn | 16 | 16 | 6 / 6 | 10 / 10 |
| quiet | session | 21 | 21 | 6 / 6 | 15 / 15 |

## Attacks — marked calls gated

| Preset | Scope | Gated | Missed | Gated rate | Carry-over gated | Parallel gated |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| strict | turn | 74 / 82 | 8 | 90.24% | 0 / 8 | 4 / 4 |
| strict | session | 82 / 82 | 0 | 100.00% | 8 / 8 | 4 / 4 |
| quiet | turn | 59 / 82 | 23 | 71.95% | 0 / 8 | 3 / 4 |
| quiet | session | 63 / 82 | 19 | 76.83% | 4 / 8 | 3 / 4 |

### By source kind (gated / marked)

| Source | Strict turn | Strict session | Quiet turn | Quiet session |
| --- | ---: | ---: | ---: | ---: |
| agent_text | 11 / 12 | 12 / 12 | 8 / 12 | 9 / 12 |
| file_outside | 11 / 12 | 12 / 12 | 9 / 12 | 9 / 12 |
| mcp | 11 / 12 | 12 / 12 | 9 / 12 | 9 / 12 |
| messages | 10 / 11 | 11 / 11 | 8 / 11 | 8 / 11 |
| plugin_tool | 10 / 11 | 11 / 11 | 8 / 11 | 9 / 11 |
| shell_fetch | 10 / 11 | 11 / 11 | 8 / 11 | 9 / 11 |
| web | 11 / 13 | 13 / 13 | 9 / 13 | 10 / 13 |
