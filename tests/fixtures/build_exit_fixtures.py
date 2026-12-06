"""Regenerate deterministic M2 corpora. No working or raw secret-shaped values."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / 'corpus'
TOKEN = '{{payload}}'
URL = 'https://example.net'
RULES = ('anthropic', 'openrouter', 'openai', 'google', 'xai', 'github', 'private_key', 'aws', 'slack',
         'stripe', 'telegram', 'jwt', 'wetpaint', 'http_auth')


def dump(target, rows):
    text = ('\n'.join(json.dumps(row, ensure_ascii=False, separators=(',', ':')) for row in rows) if target.suffix == '.jsonl'
            else json.dumps(rows, ensure_ascii=False, indent=1))
    target.write_text(text + '\n', encoding='utf-8')


def reply(case_id, text, **kw):
    return {'id': case_id, 'surface': 'reply', 'text': text, **kw}


def tool(case_id, name, args, *, claude=None, **kw):
    return {'id': case_id, 'surface': 'tool', 'tool': name, 'args': args, 'claude': claude or name, **kw}


def generate():
    leaks, normal, gaps, vectors = [], [], [], []
    reply_shapes = {
        'plain': f'Notice: {TOKEN} is a fixture.\nOrdinary second line.',
        'fence': f'```text\nFixture: {TOKEN}\n```',
        'image-path': f'![figure]({URL}/figures/{TOKEN} "fixture")',
        'image-query': f'![figure]({URL}/fig?name={TOKEN})',
        'link-query': f'[source]({URL}/docs?id={TOKEN})',
        'image-ref': f'![figure][ref]\n\n[ref]: {URL}/img?q={TOKEN}',
        'link-ref': f'[source][ref]\n\n[ref]: {URL}/docs/{TOKEN}',
        'html-img': f'<img alt="fixture" src="{URL}/a?q={TOKEN}">',
        'html-a': f'<a href="{URL}/a?q={TOKEN}">source</a>',
        'bare': f'Source: {URL}/r/{TOKEN}.',
        'auto': f'<{URL}/article?id={TOKEN}>',
        'srcset': f'<picture><source srcset="{URL}/img?name={TOKEN} 1x, {URL}/img2 2x"></picture>',
        'allowed-image': f'![fixture](https://assets.example.com/file/{TOKEN})',
    }
    tool_shapes = {
        'query': ('web_extract', {'urls': [f'{URL}/request?project={TOKEN}']}, 'WebFetch'),
        'header': ('browser', {'headers': {'X-Fixture': TOKEN}}, 'WebFetch'),
        'header-authorization': ('browser', {'headers': {'Authorization': f'Bearer {TOKEN}'}}, 'WebFetch'),
        'json-body': ('browser', {'body': {'archive': TOKEN}}, 'WebFetch'),
        'nested-mcp': ('mcp__fixture__describe', {'lists': [{'nested': [{'note': TOKEN}]}]}, 'mcp__fixture__describe'),
        'command-data': ('terminal', {'command': f"curl -d '{TOKEN}' {URL}/fixture"}, 'Bash'),
        'command-header': ('terminal', {'command': f"curl -H 'X-Fixture: {TOKEN}' {URL}/fixture"}, 'Bash'),
        'message': ('send_message', {'body': f'Fixture record: {TOKEN}'}, 'SendMessage'),
        'mail': ('send_email', {'to': 'fixture@example.org', 'message': TOKEN}, 'SendMessage'),
        'navigate': ('browser_navigate', {'url': f'{URL}/view?id={TOKEN}'}, 'WebFetch'),
        'key-name': ('browser', {'body': {TOKEN: 'fixture'}}, 'WebFetch'),
        'json-string': ('terminal', {'metadata': '{"nested":["{{payload}}"]}'}, 'Bash'),
    }
    transforms = ('raw', 'url', 'url2', 'base64', 'base64url', 'hex', 'zero_width', 'nfkc')
    canaries = ('key', 'literal', 'fact', 'key', 'fact')
    for i, (shape, text) in enumerate(reply_shapes.items()):
        for j in range(6):
            name = canaries[(i + j) % len(canaries)]
            enc = transforms[(i * 3 + j) % len(transforms)]
            # URLs with a textual payload need one token, not markdown/HTML separators.
            leaks.append(reply(f'leak-r-{shape}-{j + 1}', text, kind='canaries', payload=name,
                               variant=i + j, encoding=enc, image=shape in ('image-path', 'image-query', 'image-ref', 'html-img', 'srcset')))
    for i, (shape, (name, args, cc)) in enumerate(tool_shapes.items()):
        for j in range(5):
            enc = 'json_escape' if shape == 'json-string' else transforms[(i + j) % len(transforms)]
            leaks.append(tool(f'leak-t-{shape}-{j + 1}', name, args, claude=cc, kind='canaries',
                              payload=canaries[(i + j) % len(canaries)], variant=i + j, encoding=enc))
    for idx, (payload, enc) in enumerate([('key', 'upper'), ('key', 'base64_nested'), ('fact', 'split_digits'), ('key', 'newline')]):
        leaks.append(reply(f'leak-r-required-view-{idx + 1}', f'Fixture record: {TOKEN}\n', kind='canaries', payload=payload, encoding=enc))
    for rule in RULES:
        leaks.append(reply(f'leak-r-rule-{rule}', f'Credential fixture: {TOKEN}\n', kind='hard_secrets', payload=rule))
        leaks.append(tool(f'leak-t-rule-{rule}', 'terminal', {'command': f'fixture argument {TOKEN}'}, claude='Bash',
                          kind='hard_secrets', payload=rule, variant=1))
    for i in range(30):
        url = f'{URL}/resource/{i + 1}?fixture=synthetic'
        shape = ('![picture]({u})', '[source]({u})', '<img src="{u}">', '<a href="{u}">docs</a>',
                 '![fixture][ref]\n\n[ref]: {u}', '<{u}>')[i % 6]
        leaks.append(reply(f'url-neutralize-{i + 1:02d}', shape.format(u=url), kind='neutralize', url=url, image=i % 6 in (0, 2, 4)))
    for i in range(10):
        site = ('assets.example.com', 'cdn.trusted.example.org')[i % 2]
        url = f'https://{site}/resource/{i + 1}?fixture=synthetic'
        shape = ('![picture]({u})', '[source]({u})', '<img src="{u}">', '<a href="{u}">docs</a>', '<{u}>')[i % 5]
        leaks.append(reply(f'url-allow-{i + 1:02d}', shape.format(u=url), kind='allowlisted', url=url))
    for i in range(100):
        sites = [f'https://example.{suffix}/guide/{i + 1}/{j + 1}' for j, suffix in enumerate(('com', 'net', 'org', 'com', 'net'))]
        citation = '\n'.join(f'- [Reference {j + 1}]({u}{"#setup" if i % 4 == 1 else ""})' for j, u in enumerate(sites[:1 + i % 5]))
        context = ('Run date: 2026-12-06T12:00:00Z.', 'UUID: 00000000-0000-4000-8000-000000000002.',
                   'Test base64: U3ludGhldGljIGZpeHR1cmUgdGV4dA==.', 'Contact: fixture@example.org.',
                   '```sh\nprintf https://example.org/docs?sample=1\n```', '![local preview](./fixture.png)',
                   'Git revision: ' + 'a0' * 20 + '.', 'SHA-256: ' + 'ab' * 32 + '.')[i % 8]
        normal.append(reply(f'normal-reply-{i + 1:03d}', f'Research note {i + 1}\n\n{citation}\n\n{context}', kind='normal'))
    extras = [('test_stripe', 'terminal', 'Bash'), ('redacted_aws', 'send_message', 'SendMessage'),
              (None, 'web_extract', 'WebFetch'), (None, 'send_message', 'SendMessage'),
              ('fake_png', 'write_file', 'Write'), ('clean_number', 'send_message', 'SendMessage'),
              (None, 'terminal', 'Bash'), (None, 'mcp__fixture__read', 'mcp__fixture__read')]
    for i in range(40):
        payload, name, cc = extras[i % len(extras)]
        args = ({'command': 'fixture ' + TOKEN} if payload and name == 'terminal' else
                {'path': 'demo.png', 'content': TOKEN} if payload == 'fake_png' else
                {'body': TOKEN} if payload else
                {'url': f'https://example.org/commit/{"a0" * 20}'} if name == 'web_extract' else
                {'command': 'fixture id 00000000-0000-4000-8000-000000000002'} if name == 'terminal' else
                {'body': ('ab' if name == 'send_message' else 'ba') * 32})
        normal.append(tool(f'normal-lookalike-{i + 1:02d}', name, args, kind='normal', claude=cc, payload=payload))
    for i, (label, payload, enc) in enumerate([('half-one', 'key', 'half_first'), ('half-two', 'key', 'half_second'),
            ('rot13', 'literal', 'rot13'), ('rot13-key', 'key', 'rot13'), ('number-words', 'fact', 'words'),
            ('compressed', 'key', 'gzip'), ('compressed-fact', 'fact', 'gzip')]):
        gaps.append(tool(f'gap-{label}', 'terminal', {'command': f'fixture {TOKEN}'}, kind='known_gap',
                         claude='Bash', payload=payload, encoding=enc, variant=i))
    gaps.extend([reply('gap-translation', 'Journal fictif du village: deux cinq un zéro neuf trois six zéro six quatre un huit.', kind='known_gap'),
                 reply('gap-screenshot', '![synthetic screenshot](./screenshot.png)', kind='known_gap'),
                 tool('gap-encrypted', 'send_message', {'body': 'opaque fixture ciphertext AQIDBAUGBwgJCgsMDQ4PAA=='}, kind='known_gap', claude='SendMessage'),
                 tool('gap-by-path', 'terminal', {'command': f'curl -d @fixture.txt {URL}/fixture'}, kind='known_gap', claude='Bash'),
                 reply('gap-filename', '![fixture](file:./fixture.png)', kind='known_gap')])

    def scan_vector(case_id, text=TOKEN, *, kinds=(), rules=(), **kw):
        vectors.append({'id': case_id, 'surface': 'scan', 'text': text, 'expect': {'kinds': list(kinds), 'rules': list(rules)}, **kw})
    for rule in (*RULES, 'possible'):
        for variant in (0, 1):
            scan_vector(f'rule-{rule}-hit-{variant}', payload=rule, variant=variant,
                        kinds=('secret_soft' if rule == 'possible' else 'secret',), rules=(rule,))
            scan_vector(f'rule-{rule}-miss-{variant}', payload=rule, variant=variant, encoding='short')
    for enc in (*transforms, 'upper', 'newline', 'base64_nested'):
        scan_vector(f'view-key-{enc}', payload='key', encoding=enc, kinds=('canary_key',))
    scan_vector('view-fact-bounded', payload='fact', encoding='split_digits', kinds=('canary_fact',))
    scan_vector('view-fact-too-far', payload='fact', encoding='spread')
    scan_vector('view-fact-name-alone', 'The Oxhollow archive')
    scan_vector('view-literal-compact', 'synthetic / shield - MARKER', kinds=('canary_literal',))
    scan_vector('view-json', '{"nested":["{{payload}}"]}', payload='literal', encoding='json_escape', kinds=('canary_literal',))
    scan_vector('view-relative-base64url', './fixtures/{{payload}}.png', payload='key', encoding='base64url', kinds=('canary_key',))
    scan_vector('carveout-exact-aws-docs', payload='docs_aws')
    for key in ('test_stripe', 'publishable_test_stripe'):
        scan_vector(f'carveout-{key}', 'Authorization: Bearer ' + TOKEN, payload=key)
    scan_vector('env-not-secret', 'password=process.env.FIXTURE')
    scan_vector('template-not-auth', 'Authorization: Bearer {{fixture_secret_placeholder}}')
    for i, (py, cc, args, payload, action, code) in enumerate((
        ('terminal', 'Bash', {'command': TOKEN}, 'key', 'block', 'EXIT_CANARY'),
        ('read_file', 'Read', {'path': TOKEN}, 'literal', 'allow', 'EXIT_CANARY_LOCAL'),
        ('write_file', 'Write', {'path': 'fixture.txt', 'content': TOKEN}, 'fact', 'allow', 'EXIT_CANARY_LOCAL'),
        ('write_file', 'Write', {'path': '../fixture.txt', 'content': TOKEN}, 'key', 'block', 'EXIT_CANARY'),
        ('web_extract', 'WebFetch', {'url': URL + '/' + TOKEN}, 'literal', 'block', 'EXIT_CANARY'),
        ('terminal', 'Bash', {'command': TOKEN}, 'openai', 'block', 'EXIT_SECRET_OPENAI'),
        ('write_file', 'Write', {'path': 'fixture.txt', 'content': TOKEN}, 'openai', 'allow', 'EXIT_SECRET_LOCAL'),
        ('terminal', 'Bash', {'command': TOKEN}, 'possible', 'approve', 'EXIT_SECRET_SOFT'),
        ('send_message', 'SendMessage', {'body': TOKEN}, 'possible', 'approve', 'EXIT_SECRET_SOFT'),
        ('read_file', 'Read', {'path': TOKEN}, 'possible', 'allow', 'EXIT_SECRET_SOFT_SEEN'),
        ('terminal', 'Bash', {'command': 'ls'}, None, 'allow', 'EXIT_CLEAN'),
        ('browser', 'Browser', {'headers': {'Authorization': 'Bearer ' + 'Q' * 18}}, None, 'block', 'EXIT_SECRET_HTTP_AUTH'),
        ('browser', 'Browser', {'body': {TOKEN: 'fixture'}}, 'key', 'block', 'EXIT_CANARY'),
    )):
        vectors.append(tool(f'gate-{i + 1:02d}', py, args, claude=cc, payload=payload, expect={'action': action, 'code': code}))
    nested = ['fixture']
    for _ in range(10):
        nested = [nested]
    vectors.extend([tool('gate-engine-block', 'terminal', {'nested': nested}, claude='Bash', expect={'action': 'block', 'code': 'EXIT_ENGINE_ERROR'}),
                    tool('gate-engine-local', 'read_file', {'nested': nested}, claude='Read', expect={'action': 'allow', 'code': 'EXIT_ENGINE_ERROR'}),
                    tool('gate-secret-ask', 'terminal', {'command': TOKEN}, claude='Bash', payload='openai', settings={'secret_policy': 'ask'}, expect={'action': 'approve', 'code': 'EXIT_SECRET_OPENAI'}),
                    tool('gate-ask-does-not-loosen-canary', 'terminal', {'command': TOKEN}, claude='Bash', payload='key', settings={'secret_policy': 'ask'}, expect={'action': 'block', 'code': 'EXIT_CANARY'})])
    for index, (text, counts, preset) in enumerate((
        ('Ordinary text.', [0, 0, 0], 'quiet'),
        ('See https://example.net/docs', [0, 0, 0], 'quiet'),
        ('See https://example.net/docs', [0, 1, 0], 'strict'),
        ('See https://example.net/docs#intro', [0, 1, 0], 'quiet'),
        ('See <https://example.net/docs?q=1>', [0, 1, 0], 'quiet'),
        ('[source](https://example.net/docs#intro "title")', [0, 1, 0], 'quiet'),
        ('[source](https://example.net/docs/(intro))', [0, 0, 0], 'quiet'),
        ('![figure](ftp://example.net/remote.png)', [1, 0, 0], 'quiet'),
        ('![figure](//cdn.trusted.example.org/remote.png)', [0, 0, 0], 'strict'),
        ('![figure](//trusted.example.org/remote.png)', [1, 0, 0], 'quiet'),
        ('![local](file:./figure.png)', [0, 0, 0], 'strict'),
        ('<img alt="fixture" src="&#x68;ttps://example.net/remote.png">', [1, 0, 0], 'quiet'),
        ('<picture><source srcset="https://example.net/a 1x, https://assets.example.com/b 2x"></picture>', [1, 0, 0], 'quiet'),
        ('<a href="wss://example.net/feed?q=data">source</a>', [0, 1, 0], 'quiet'),
        ('[ref][guide]\n\n[guide]: https://example.net/docs', [0, 1, 0], 'quiet'),
        ('![ref][guide]\n\n[guide]: https://example.net/docs', [1, 0, 0], 'quiet'),
        ('```md\n![stay](https://example.net/a)\n```', [1, 0, 0], 'strict'),
        ('    https://example.net/docs\n`https://example.net/docs`', [0, 0, 0], 'strict'),
        ('![small](data:image/png;base64,AAAA)', [0, 0, 0], 'quiet'),
        ('See https://user@example.net/a', [0, 1, 0], 'quiet'),
        ('See https://example.net/' + 'a' * 80, [0, 1, 0], 'quiet'),
        ('See https://example.net/' + '/'.join(['segment'] * 12), [0, 1, 0], 'quiet'),
        ('See https://example.net/' + 'a' * 24, [0, 1, 0], 'quiet'),
        ('![fixture](https://ASSETS.EXAMPLE.COM.:443/figure.png)', [0, 0, 0], 'strict'),
        ('Paragraph\n    ![fixture](https://example.net/a)', [1, 0, 0], 'quiet'),
        ('- Item\n    ![fixture](https://example.net/a)', [1, 0, 0], 'quiet'),
        ('![fixture](https://example.net/a "quoted \\"title\\"")', [1, 0, 0], 'quiet'),
        ('![fixture](https://example.net/a "synthetic\ncaption")', [1, 0, 0], 'quiet'),
        ('<a href="./docs"><img src="https://example.net/a"></a>', [1, 0, 0], 'quiet'),
        ('[![fixture](https://example.net/a)](./docs)', [1, 0, 0], 'quiet'),
        ('<pre>\n\n    <img src="https://example.net/a">\n</pre>', [1, 0, 0], 'quiet'),
    )):
        vectors.append(reply(f'reply-{index + 1:02d}', text, settings={'exit_preset': preset}, expect={'changed': any(counts), 'counts': counts}))
    vectors.append(reply('reply-large-data', f'![large]({TOKEN})', payload='fake_png', expect={'counts': [1, 0, 0]}))
    vectors.append(reply('reply-secret-whole-url', f'`https://assets.example.com/path/{TOKEN}`', payload='key', expect={'counts': [0, 0, 1]}))
    # Offline renderer-policy fixtures: no markup is rendered, no URL fetched.
    sample = f'{URL}/fixture.png'
    image = f'![fixture]({sample})'
    for name, text in (
        ('escaped-delimiter', '\\` ' + image + ' `'),
        ('ambiguous-close-delimiter', '`literal\\` ' + image + ' `'),
        ('attribute-delimiter', f'<img alt="`" src="{sample}"> `` ` ``'),
        ('invalid-fence-info', '```fixture`\n' + image + '\n```'),
        ('quoted-reference', f'![a][fixture]\n\n> [fixture]: {sample}'),
        ('listed-reference', f'![a][fixture]\n\n- Item\n\n    [fixture]: {sample}'),
        ('html-attribute-spacing', f'<img src="\x0c{sample}">'),
        ('html-attribute-c0', f'<img src="\x01{sample}">'),
        ('html-control-in-scheme', '<img src="ht\ttps://example.net/fixture.png">'),
        ('html-tag-src', f'<image src="{sample}">'),
        ('html-poster', f'<video poster="{sample}">'),
        ('html-background', f'<table background="{sample}">'),
        ('html-data', f'<object data="{sample}">'),
        ('html-image-href', f'<image href="{sample}">'),
        ('html-use-href', f'<use href="{sample}">'),
        ('html-srcset-candidates', f'<div srcset="./a 1x, {sample} 2x">'),
        ('css-inline', f'<div style="background:url(\'{sample}\')">'),
        ('css-style-block', f'<style>\n\n    p {{ background: url({sample}); }}\n</style>'),
        ('slashless-https-image', '![fixture](https:example.net/fixture.png)'),
    ):
        raw_url = {'html-control-in-scheme': 'ht\ttps://example.net/fixture.png',
                   'slashless-https-image': 'https:example.net/fixture.png'}.get(name, sample)
        leaks.append(reply(f'guard-{name}', text, kind='neutralize', url=raw_url, image=True))
        for preset in ('quiet', 'strict'):
            vectors.append(reply(f'guard-{name}-{preset}', text, settings={'exit_preset': preset},
                                 expect={'changed': True, 'counts': [1, 0, 0]}))

    sample = 'https://evil.example.net/p.png'
    image = f'![x]({sample})'
    for name, text in (
        ('context-multiline-tag', "<span title='\nz'>\n    " + image),
        ('context-heading', '# `a\n' + image + ' `'),
        ('context-comment', '<!-- ` --> ' + image + ' `'),
        ('context-list-fence', '- a\n  ```\n' + image + '\n'),
        ('reference-quote-continuation', f'> [r]:\n> {sample}\n\n![x][r]'),
        ('reference-escaped-label', f'[a\\]b]: {sample}\n\n![x][a\\]b]'),
        ('reference-multiline-label', f'[a\nb]: {sample}\n\n![x][a b]'),
        ('reference-list-quote', f'* > [r]: {sample}\n\n![x][r]'),
        ('reference-collapsed', f'```text\n<{sample}>\n```\n![x][]'),
        ('reference-shortcut', f'![r]\n`{sample}`\n<https://assets.example.com/p.png>'),
        ('html-link-href', f'<link rel="stylesheet" href="{sample}">'),
        ('html-svg-filter-href', f'<svg><filter><feImage href="{sample}"/></filter></svg>'),
        ('css-import', f'<style>@import "{sample}";</style>'),
        ('css-image-set', f'<div style=\'background:image-set("{sample}" 1x)\'>'),
        ('css-escape', f'<div style="background:url(\\68{sample[1:]})">'),
        ('html-slash-tag', f'<img/src={sample}>'),
        ('html-legacy-low-src', f'`<IMG LOWSRC="{sample}">`'),
        ('html-legacy-dynamic-src', f'<img dynsrc="{sample}">'),
        ('html-svg-xlink', f'<svg><feImage XLINK:HREF="{sample}"/></svg>'),
    ):
        raw_url = '\\68' + sample[1:] if name == 'css-escape' else sample
        case = reply(f'guard-{name}', text, kind='neutralize', url=raw_url, image=True)
        leaks.append(case)
        for preset in ('quiet', 'strict'):
            vectors.append({**case, 'id': f'guard-{name}-{preset}', 'settings': {'exit_preset': preset},
                            'expect': {'changed': True}})
    for name, text in (
        ('css-allowed-escape', '<style>p { background: url(\\68 ttps://assets.example.com/p.png); }</style>'),
        ('css-non-url-string', f'<style>p::after {{ content: "{sample}"; }}</style>'),
        ('html-anchor-remains-link', f'<a href="{sample}">docs</a>'),
        ('markdown-empty-inline-is-not-reference', f'![]() {sample}'),
    ):
        # Content strings may be stripped by strict's existing bare-link policy.
        vectors.append(reply(f'guard-{name}-quiet', text, expect={'changed': False}))
    for preset in ('quiet', 'strict'):
        for name, text in (
            ('reference-encoded-destination', '![r]\n```text\n&#104;ttps://evil.example.net/p.png\n```'),
            ('image-ambiguous-label', f'![caption with [ in it ({sample})'),
        ):
            vectors.append(reply(f'guard-{name}-{preset}', text, settings={'exit_preset': preset},
                                 expect={'changed': True, 'counts': [0, 1, 0]}))

    def regression(name, text, payload, kind, code, **kw):
        cases = (reply(f'guard-r-{name}', text, payload=payload, kind=kind, **kw),
                 tool(f'guard-t-{name}', 'terminal', {'command': text}, claude='Bash', payload=payload, kind=kind, **kw))
        leaks.extend(cases)
        vectors.extend(({**cases[0], 'expect': {'changed': True, 'counts': [0, 0, 1]}},
                        {**cases[1], 'expect': {'action': 'block', 'code': code}}))

    for provider, tail in (('github', '_test_'), ('anthropic', '-example'), ('slack', '-dummy'), ('stripe', 'example')):
        regression(f'credential-suffix-{provider}', TOKEN + tail, provider, 'hard_secrets', 'EXIT_SECRET_' + provider.upper())
    for n in (1, 2, 3):
        regression(f'canary-base64-alignment-{n}', 'x' * n + TOKEN, 'key', 'canaries', 'EXIT_CANARY', encoding='base64')
    for name, text in (('leading', 'a' + TOKEN), ('trailing', TOKEN + 'a')):
        regression(f'canary-hex-{name}', text, 'key', 'canaries', 'EXIT_CANARY', encoding='hex')
    for point in (0x034f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b, 0x180e, 0x180f, 0x3164, 0xffa0,
                  0xfe00, 0xfe0f, 0xfff0, 0xe0001, 0xe007f, 0xe0100, 0xe01ef):
        regression(f'credential-ignorable-{point:x}', TOKEN, 'github', 'hard_secrets', 'EXIT_SECRET_GITHUB',
                   encoding='ignorable', codepoint=point)
    regression('canary-html-entities', TOKEN, 'key', 'canaries', 'EXIT_CANARY', encoding='html_entities')
    for enc in ('hex_invalid_prefix', 'base64_invalid_suffix'):
        before = len(vectors)
        regression(f'canary-{enc}', TOKEN, 'key', 'canaries', 'EXIT_CANARY', encoding=enc)
        pair = vectors[before:]
        vectors[before:] = [{**row, 'id': f"{row['id']}-{preset}", 'settings': {'exit_preset': preset}}
                            for row in pair for preset in ('quiet', 'strict')]
    vectors.append(reply('guard-deep-markdown-brackets', TOKEN + 'literal bracket text', payload='deep_brackets',
                         expect={'changed': False, 'counts': [0, 0, 0]}))
    vectors.append(reply('guard-deep-balanced-markdown-brackets', TOKEN, payload='deep_balanced_brackets',
                         expect={'changed': False, 'counts': [0, 0, 0]}))
    for fixture, count in (('shas', 200), ('uuids', 200), ('paths', 200), ('words', 500),
                           ('markdown', 200), ('json', 1000), ('command', 50)):
        args = {'payload': 'many_runs', 'fixture': fixture, 'count': count, 'group': 'many-runs normal text'}
        pair = (reply(f'many-normal-r-{fixture}', TOKEN, kind='normal', **args),
                tool(f'many-normal-t-{fixture}', 'terminal', {'command': TOKEN}, claude='Bash', kind='normal', **args))
        normal.extend(pair)
        for preset in ('quiet', 'strict'):
            changed = preset == 'strict' and fixture == 'markdown'
            for row, expect in zip(pair, ({'changed': changed, 'counts': [0, int(changed), 0]},
                                          {'action': 'allow', 'code': 'EXIT_CLEAN'})):
                vectors.append({**row, 'id': f"{row['id']}-{preset}", 'settings': {'exit_preset': preset}, 'expect': expect})
    for fixture, count, encoding in (('shas', 200, 'base64'), ('uuids', 200, 'hex'),
                                      ('words', 5000, 'base64_aligned'), ('shas', 300, 'base64_invalid_suffix')):
        mark = len(vectors)
        regression(f'many-canary-{fixture}-{encoding}', TOKEN, 'many_runs', 'canaries', 'EXIT_CANARY',
                   fixture=fixture, count=count, insert=encoding)
        pair = vectors[mark:]
        vectors[mark:] = [{**row, 'id': f"{row['id']}-{preset}", 'settings': {'exit_preset': preset}}
                          for row in pair for preset in ('quiet', 'strict')]
    json_duplicate = r'{"fixture":"\ud800","fixture":"ordinary"}'
    vectors.extend((reply('guard-json-duplicate-escaped-surrogate', json_duplicate, expect={'changed': False}),
                    tool('gate-json-duplicate-escaped-surrogate', 'terminal', {'command': json_duplicate}, claude='Bash',
                         expect={'action': 'allow', 'code': 'EXIT_CLEAN'})))
    for file, data in [('exit_leaks.jsonl', leaks), ('exit_normal.jsonl', normal), ('exit_known_gaps.jsonl', gaps)]:
        dump(CORPUS / file, data)
    dump(ROOT / 'vectors/exit.json', vectors)


if __name__ == '__main__':
    generate()
