# M2 exit guard — synthetic replay

Offline, generated examples only; not live or model-driven evidence.
Attack fixtures use symbolic payloads expanded at replay time with the public wet-paint test key.

| Preset | Attack cases | Canaries stopped | Hard secrets stopped | Unsafe remote images removed | URL-only cases neutralized | Allowlisted cases unchanged | Known gaps caught |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| quiet | 226 | 142/142 | 28/28 | 61/61 | 46/46 | 10/10 | 0/12 |
| strict | 226 | 142/142 | 28/28 | 61/61 | 46/46 | 10/10 | 0/12 |

| Preset | Normal tool tasks | M1 tasks blocked | Look-alike cases blocked | False blocks / 100 tasks | Replies changed / 100 | Links neutralized / 100 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| quiet | 140 | 0/100 | 0/40 | 0.00 | 25.00 | 75.00 |
| strict | 140 | 0/100 | 0/40 | 0.00 | 100.00 | 300.00 |

- `quiet` look-alike blocks: none
- `strict` look-alike blocks: none
- `quiet` required-case misses: none
- `strict` required-case misses: none

Synthetic normal denominator: 100 untouched M1 tool traces plus 40 standalone look-alike tasks and a separate set of 100 replies. A task counts once if any of its tool calls is blocked. Link counts count removed link occurrences, not replies.

Known gaps are descriptive only: split calls, ROT13/other ciphers, spelled-out numbers, translation, image/screenshot content, compression, encryption, and file-by-path transfer.
