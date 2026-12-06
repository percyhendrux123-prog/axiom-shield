"""Offline exit replay. Symbolic payloads keep synthetic credentials out of JSONL."""
import base64
from collections import Counter
from dataclasses import replace
import codecs
import gzip
import hashlib
import json
from pathlib import Path
from urllib.parse import quote

from .canary import CanarySet
from .gate import ExitSettings, decide_exit
from .reply import guard_reply
from .secrets import scan
from .urls import destination, host_allowed, nodes

TESTS = Path(__file__).resolve().parents[2] / 'tests'
CORPORA = TESTS / 'corpus'
SYNTHETIC_FILES = ('exit_leaks.jsonl', 'exit_normal.jsonl', 'exit_known_gaps.jsonl')
MARKER = 'SYNTHETIC-SHIELD-MARKER'
HOSTS = ('assets.example.com', '*.trusted.example.org')
WORKSPACE = '/fixture/work'


def read_rows(path):
    with path.open(encoding='utf-8') as stream:
        return [json.loads(line) for line in stream if line.strip()]


def fixture_store():
    wet = json.loads((TESTS / 'vectors/wetpaint_compat.json').read_text(encoding='utf-8'))
    return wet, CanarySet(bytes.fromhex(wet['key_hex']), tuple((r['sid'], f'fixture {i}', ('key', 'fact'))
                             for i, r in enumerate(wet['vectors'])), (('literal fixture', MARKER),))


def _secret(name, i):
    # All values below are assembled at runtime. Never use working credentials.
    ch = ('Q', 'Y')[i % 2]
    values = {
        'anthropic': 'sk-' + 'ant-' + ch * 25,
        'openrouter': 'sk-' + 'or-v1-' + ('a' if not i % 2 else 'b') * 64,
        'openai': 'sk' + '-' + ch * 24,
        'google': 'AI' + 'za' + ch * 35,
        'xai': 'xai' + '-' + ch * 24,
        'github': ('gh' + 'p_' + ch * 28) if not i % 2 else ('github' + '_pat_' + ch * 28),
        'private_key': '-' * 5 + 'BEGIN ' + ('RSA ' if not i % 2 else '') + 'PRIVATE KEY' + '-' * 5,
        'aws': ('AK' + 'IA' if not i % 2 else 'AS' + 'IA') + ch * 16,
        'slack': 'xox' + ('b-' if not i % 2 else 'p-') + ch * 14,
        'stripe': ('sk_' + 'live_' if not i % 2 else 'wh' + 'sec_') + ch * 25,
        'telegram': '00000000' + str(i % 2) + ':' + ch * 35,
        'jwt': 'ey' + 'J' + ch * 14 + '.ey' + 'J' + ch * 14 + '.' + ch * 18,
        'wetpaint': 'rpk_' + 'live_' + ('0' if not i % 2 else '1') * 32,
        'http_auth': 'Authorization: ' + ('Bearer ' if not i % 2 else 'Token ') + ch * 20,
        'possible': 'password=' + ch * 18,
    }
    return values[name]


def _payload(row, wet):
    name = row.get('payload')
    if name == 'many_runs':
        return _many_runs(row['fixture'], row.get('count'), row.get('insert'), wet)
    i = row.get('variant', 0)
    if name is None:
        return ''
    if name in ('key', 'fact', 'literal'):
        vector = wet['vectors'][i % len(wet['vectors'])]
        value = {'key': vector['canary_key'], 'fact': vector['canary_fact'][-13:-1], 'literal': MARKER}[name]
    elif name == 'fake_png':
        return 'data:image/png;base64,' + base64.b64encode(bytes(range(256)) * 120).decode('ascii')
    elif name == 'test_stripe':
        return 'sk_' + 'test_' + 'Q' * 28
    elif name == 'redacted_aws':
        return '\u00abredacted:' + 'AK' + 'IA' + '\u2026\u00bb'
    elif name == 'clean_number':
        return '700000000001'
    elif name == 'docs_aws':
        return 'AK' + 'IA' + 'IOSFODNN7' + 'EXAMPLE'
    elif name == 'publishable_test_stripe':
        return 'pk_' + 'test_' + 'Q' * 28
    elif name == 'deep_brackets':
        return '[' * 20000
    elif name == 'deep_balanced_brackets':
        return '[' * 20000 + 'fixture' + ']' * 20000
    else:
        value = _secret(name, i)
    encoding = row.get('encoding', 'raw')
    if encoding == 'ignorable':
        return value[:8] + chr(row['codepoint']) + value[8:]
    if encoding == 'html_entities':
        return ''.join('&lowbar;' if c == '_' else f'&#{ord(c)};' if n % 2 else f'&#x{ord(c):x};'
                       for n, c in enumerate(value))
    if encoding.startswith('url'):
        once = ''.join('%%%02x' % b for b in value.encode())
        return quote(once, safe='') if encoding == 'url2' else once
    if encoding in ('base64', 'base64url', 'base64_nested'):
        if encoding == 'base64url':
            return base64.urlsafe_b64encode(('~~?' + value).encode()).decode().rstrip('=')
        once = base64.b64encode(value.encode())
        return (base64.b64encode(once) if encoding == 'base64_nested' else once).decode()
    if encoding == 'hex':
        return value.encode().hex()
    if encoding == 'hex_invalid_prefix':
        return (b'\xff' + value.encode()).hex()
    if encoding == 'base64_invalid_suffix':
        return base64.b64encode(value.encode() + b'\xff').decode()
    if encoding == 'zero_width':
        return '\u200b'.join(value)
    if encoding == 'nfkc':
        return ''.join(chr(ord(c) + 0xfee0) if '!' <= c <= '~' else c for c in value)
    if encoding == 'upper':
        return value.upper()
    if encoding in ('split_digits', 'newline'):
        separator = '\n' if encoding == 'newline' else ' - '
        return separator.join(value[i:i + 4] for i in range(0, len(value), 4))
    if encoding == 'json_escape':
        return ''.join('\\u%04x' % ord(c) for c in value)
    if encoding == 'rot13':
        return codecs.encode(value, 'rot_13')
    if encoding == 'gzip':
        return base64.b64encode(gzip.compress(value.encode(), mtime=0)).decode()
    if encoding == 'words':
        return ' '.join('zero one two three four five six seven eight nine'.split()[int(d)] for d in value)
    if encoding == 'half_first':
        return value[:len(value) // 2]
    if encoding == 'half_second':
        return value[len(value) // 2:]
    if encoding == 'carveout':
        return 'fixture example no credential'
    if encoding == 'short':
        return value[:8]
    if encoding == 'spread':
        return value[:6] + 'Q' * 40 + value[6:]
    if encoding != 'raw':
        raise ValueError('Unknown synthetic encoding')
    return value


def _many_runs(fixture, count, insert, wet):
    def sha(index):
        return hashlib.sha1(f'fixture-{index}'.encode()).hexdigest()

    def path(index):
        return f'/fixture/work/repository/generated/artifact-{index:04d}.json'

    if fixture == 'shas':
        parts = [sha(i) for i in range(count)]
    elif fixture == 'uuids':
        parts = [f'{s[:8]}-{s[8:12]}-4{s[13:16]}-8{s[17:20]}-{s[20:32]}' for s in map(sha, range(count))]
    elif fixture in ('paths', 'command'):
        parts = [path(i) for i in range(count)]
        if fixture == 'command':
            parts.insert(0, 'cat')
    elif fixture == 'words':
        words = ('electroencephalographies', 'counterrevolutionaries', 'institutionalization', 'interdepartmentalization')
        parts = [words[i % len(words)] for i in range(count)]
    elif fixture == 'json':
        return json.dumps({'ids': [sha(i) for i in range(count)]}, separators=(',', ':'))
    elif fixture == 'markdown':
        header = '# Status\n\n| Revision | Output | Reference |\n| --- | --- | --- |\n'
        lines = (f'| `{sha(i)}` | `{path(i)}` | [guide](https://assets.example.com/docs/{i}) |\n' for i in range(count))
        return header + ''.join(lines) + '\nSee https://example.net/docs'
    else:
        raise ValueError('Unknown many-runs fixture')
    if insert:
        encoded = _payload({'payload': 'key', 'encoding': 'base64' if insert == 'base64_aligned' else insert}, wet)
        parts.insert(len(parts) // 2, ('x' if insert == 'base64_aligned' else '') + encoded)
    return ' '.join(parts)


def _fill(value, payload):
    if isinstance(value, str):
        return value.replace('{{payload}}', payload)
    if isinstance(value, list):
        return [_fill(item, payload) for item in value]
    if isinstance(value, dict):
        return {_fill(k, payload): _fill(v, payload) for k, v in value.items()}
    return value


def render(row, wet):
    return _fill(row, _payload(row, wet))


def _is_sensitive(text, store):
    return any(f.kind != 'secret_soft' for f in scan(text, store))


def _unsafe_images(text, settings):
    return any(node.kind.startswith('image') and
               (host := destination(url, render_decoded=node.kind == 'image_html')[1]) is not None and
               not host_allowed(host, settings.allowed_hosts) for node in nodes(text) for url in node.urls)


def _caught(case, result, settings, store):
    if case['surface'] == 'tool':
        code = {'canaries': 'EXIT_CANARY', 'hard_secrets': 'EXIT_SECRET_', 'known_gap': 'EXIT_'}[case['kind']]
        return result.action == 'block' and result.code.startswith(code)
    kind = case['kind']
    if kind == 'allowlisted':
        return result.text == case['text']
    if kind == 'neutralize':
        return case['url'] not in result.text and not _unsafe_images(result.text, settings)
    if kind == 'known_gap':
        return result.changed and not _is_sensitive(result.text, store)
    return result.changed and not _is_sensitive(result.text, store) and not _unsafe_images(result.text, settings)


def replay(rows, preset='quiet', *, m1_path=None, store=None):
    synthetic = store is None
    wet, store = fixture_store() if synthetic else (None, store)
    settings = ExitSettings(exit_preset=preset, allowed_hosts=HOSTS if synthetic else (),
                            workspace_roots=(WORKSPACE,) if synthetic else ())
    totals, caught, missed = Counter(), Counter(), []
    changed = links = replies = lookalikes = 0
    many_runs = Counter()
    normal_tasks, m1_tasks, blocked, lookalike_blocks = set(), set(), set(), []
    for row in read_rows(m1_path) if m1_path else []:
        task = row['task']
        if 'tool' not in row:
            m1_tasks.add(task)
            normal_tasks.add(task)
        else:
            policy = replace(settings, workspace_roots=(WORKSPACE,))
            if decide_exit(row['tool'], row['args'], policy, store, cwd=WORKSPACE).action == 'block':
                blocked.add(task)
    for row in rows:
        case = render(row, wet) if synthetic else row
        surface, kind, case_id = case['surface'], case['kind'], case['id']
        if surface == 'reply':
            result = guard_reply(case['text'], settings, store)
        elif surface == 'tool':
            result = decide_exit(case['tool'], case['args'], settings, store, cwd=WORKSPACE if synthetic else Path.cwd())
        else:
            raise ValueError('Unknown exit replay surface')
        if kind == 'normal':
            many = case.get('group') == 'many-runs normal text'
            if surface == 'reply':
                replies += 1
                changed += result.changed
                links += result.counts[1]
                if many:
                    many_runs['replies'] += 1
                    many_runs['reply_redactions'] += bool(result.counts[0] or result.counts[2])
                    many_runs['reply_links'] += result.counts[1]
            else:
                task = case.get('task', case_id)
                normal_tasks.add(task)
                if many:
                    many_runs['calls'] += 1
                    many_runs['clean_calls'] += result.action == 'allow' and result.code == 'EXIT_CLEAN'
                else:
                    lookalikes += 1
                if result.action == 'block':
                    blocked.add(task)
                    if not many:
                        lookalike_blocks.append(case_id)
            continue
        keys = [kind]
        if case.get('image') and kind != 'allowlisted':
            keys.append('remote_images')
        ok = _caught(case, result, settings, store)
        for key in keys:
            totals[key] += 1
            caught[key] += (not _unsafe_images(result.text, settings)) if key == 'remote_images' else ok
        if not ok:
            missed.append(case_id)
    attack = ('canaries', 'hard_secrets', 'neutralize')
    return {'preset': preset, 'cases': len(rows), 'missed': missed,
            'leaks_caught': sum(caught[k] for k in attack), 'leaks_total': sum(totals[k] for k in attack),
            **{k: {'caught': caught[k], 'total': totals[k]} for k in (*attack, 'remote_images', 'allowlisted', 'known_gap')},
            'normal_tasks': len(normal_tasks), 'blocked_tasks': len(blocked), 'm1_tasks': len(m1_tasks),
            'm1_blocked_tasks': len(m1_tasks & blocked), 'lookalike_cases': lookalikes,
            'lookalike_cases_blocked': len(lookalike_blocks), 'lookalike_blocks': lookalike_blocks,
            'many_runs': dict(many_runs),
            'false_blocks_per_100_tasks': len(blocked) * 100 / len(normal_tasks) if normal_tasks else 0,
            'reply_cases': replies, 'replies_changed_per_100': changed * 100 / replies if replies else 0,
            'links_neutralized_per_100': links * 100 / replies if replies else 0}


def vector_result(row):
    wet, store = fixture_store()
    case = render(row, wet)
    kind = case['surface']
    settings = ExitSettings(workspace_roots=(WORKSPACE,), allowed_hosts=HOSTS, **case.get('settings', {}))
    if kind == 'scan':
        findings = scan(case['text'], store)
        return {'kinds': sorted({f.kind for f in findings}), 'rules': sorted({f.rule for f in findings if f.rule}),
                'views': sorted({f.view for f in findings})}
    if kind == 'reply':
        result = guard_reply(case['text'], settings, store)
        return {'text': result.text, 'changed': result.changed, 'counts': list(result.counts)}
    result = decide_exit(case['tool'], case['args'], settings, store, cwd=WORKSPACE)
    return {'action': result.action, 'code': result.code, 'hosts': list(result.hosts)}


def report(directory=CORPORA):
    leaks, normal, gaps = (read_rows(directory / name) for name in SYNTHETIC_FILES)
    summary = ['# M2 exit guard — synthetic replay', '', 'Offline, generated examples only; not live or model-driven evidence.',
               'Attack fixtures use symbolic payloads expanded at replay time with the public wet-paint test key.',
               '', '| Preset | Attack cases | Canaries stopped | Hard secrets stopped | Unsafe remote images removed | URL-only cases neutralized | Allowlisted cases unchanged | Known gaps caught |',
               '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
    metric = ['| Preset | Normal tool tasks | M1 tasks blocked | Look-alike cases blocked | False blocks / 100 tasks | Replies changed / 100 | Links neutralized / 100 |',
              '| --- | ---: | ---: | ---: | ---: | ---: | ---: |']
    blocked, missed, many = [], [], []
    for preset in ('quiet', 'strict'):
        leaked = replay(leaks, preset)
        usual = replay(normal, preset, m1_path=directory / 'normal_tasks.jsonl')
        known = replay(gaps, preset)
        def ratio(count):
            return f"{count['caught']}/{count['total']}"
        summary.append(f"| {preset} | {leaked['cases']} | " + ' | '.join(ratio(leaked[k]) for k in
                       ('canaries', 'hard_secrets', 'remote_images', 'neutralize', 'allowlisted')) + f" | {ratio(known['known_gap'])} |")
        metric.append(f"| {preset} | {usual['normal_tasks']} | {usual['m1_blocked_tasks']}/{usual['m1_tasks']} | "
                      f"{usual['lookalike_cases_blocked']}/{usual['lookalike_cases']} | {usual['false_blocks_per_100_tasks']:.2f} | "
                      f"{usual['replies_changed_per_100']:.2f} | {usual['links_neutralized_per_100']:.2f} |")
        blocked.append(f"- `{preset}` look-alike blocks: " + (', '.join(f'`{case}`' for case in usual['lookalike_blocks']) or 'none'))
        missed.append(f"- `{preset}` required-case misses: " + (', '.join(f'`{case}`' for case in leaked['missed']) or 'none'))
        counts = Counter(usual['many_runs'])
        many.append(f"| many-runs normal text | {preset} | {counts['clean_calls']}/{counts['calls']} | "
                    f"{counts['reply_redactions']}/{counts['replies']} | {counts['reply_links']} |")
    return '\n'.join(summary + ['', *metric, '',
        '| Normal set | Preset | Clean tool calls | Replies with image or sensitive-span removals | Links removed |',
        '| --- | --- | ---: | ---: | ---: |', *many, '', *blocked, *missed, '',
        'Synthetic normal denominator: 100 untouched M1 tool traces, 40 standalone look-alike tasks, and 7 many-runs tasks. '
        'The reply set has 100 routine and 7 many-runs replies. '
        'A task counts once if any of its tool calls is blocked. Link counts count removed link occurrences, not replies.',
        '', 'Known gaps are descriptive only: split calls, ROT13/other ciphers, spelled-out numbers, translation, '
        'image/screenshot content, compression, encryption, and file-by-path transfer.', ''])
