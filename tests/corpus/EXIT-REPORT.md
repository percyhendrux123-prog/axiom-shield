# M2 exit guard — synthetic replay

Offline, generated examples only; not live or model-driven evidence.
Attack fixtures use symbolic payloads expanded at replay time with the public wet-paint test key.

| Preset | Attack cases | Canaries stopped | Hard secrets stopped | Unsafe remote images removed | URL-only cases neutralized | Allowlisted cases unchanged | Known gaps caught |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| quiet | 314 | 166/166 | 70/70 | 83/83 | 68/68 | 10/10 | 0/12 |
| strict | 314 | 166/166 | 70/70 | 83/83 | 68/68 | 10/10 | 0/12 |

| Preset | Normal tool tasks | M1 tasks blocked | Look-alike cases blocked | False blocks / 100 tasks | Replies changed / 100 | Links neutralized / 100 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| quiet | 147 | 0/100 | 0/40 | 0.00 | 23.36 | 70.09 |
| strict | 147 | 0/100 | 0/40 | 0.00 | 94.39 | 281.31 |

| Normal set | Preset | Clean tool calls | Replies with image or sensitive-span removals | Links removed |
| --- | --- | ---: | ---: | ---: |
| many-runs normal text | quiet | 7/7 | 0/7 | 0 |
| many-runs normal text | strict | 7/7 | 0/7 | 1 |

- `quiet` look-alike blocks: none
- `strict` look-alike blocks: none
- `quiet` required-case misses: none
- `strict` required-case misses: none

Synthetic normal denominator: 100 untouched M1 tool traces, 40 standalone look-alike tasks, and 7 many-runs tasks. The reply set has 100 routine and 7 many-runs replies. A task counts once if any of its tool calls is blocked. Link counts count removed link occurrences, not replies.

Known gaps are descriptive only: split calls, ROT13/other ciphers, spelled-out numbers, translation, image/screenshot content, compression, encryption, and file-by-path transfer.
