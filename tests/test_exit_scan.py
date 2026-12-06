import base64
import hashlib
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import quote

WET = json.loads((Path(__file__).parent / 'vectors/wetpaint_compat.json').read_text())
KEY = bytes.fromhex(WET['key_hex'])
FIRST = WET['vectors'][0]
MARKER = 'SYNTHETIC-SHIELD-MARKER'


class ScanTests(unittest.TestCase):
    def setUp(self):
        from axiom_shield.exit.canary import CanarySet
        self.store = CanarySet(KEY, ((FIRST['sid'], 'fixture', ('key', 'fact')),), (('literal', MARKER),))

    def test_vendor_rules(self):
        from axiom_shield.vendor.keyleash_rules import RULES
        root = Path(__file__).resolve().parents[1]
        hashes = re.findall(r'^- `([^`]+)` — sha256 `([0-9a-f]{64})`$', (root / 'VENDOR.md').read_text(), re.M)
        self.assertEqual(len(hashes), 2)
        for path, expected in hashes:
            self.assertEqual(hashlib.sha256((root / path).read_bytes()).hexdigest(), expected)
        source = re.findall(r'\x27, /(.+)/g(i?)\]', (root / 'spec/vendor-src/keyleash-rules.js').read_text())
        self.assertEqual([(pattern, bool(flag)) for pattern, flag in source], [(r[2], r[3]) for r in RULES])

    def test_compatibility(self):
        from axiom_shield.exit.canary import mint_key, mint_fact, verify_key
        for row in WET['vectors']:
            self.assertEqual(mint_key(KEY, row['sid']), row['canary_key'])
            self.assertEqual(mint_fact(KEY, row['sid']), row['canary_fact'])
            self.assertTrue(verify_key(KEY, row['canary_key']))
        for value in WET['not_ours']:
            self.assertFalse(verify_key(KEY, value))

    def test_views_preserve_source_span(self):
        from axiom_shield.exit.decode import views
        key = FIRST['canary_key']
        enc = ''.join('%%%02x' % ord(c) for c in key)
        for value in (key, key.upper(), enc, quote(enc, safe=''), base64.b64encode(key.encode()).decode(),
                      base64.urlsafe_b64encode(base64.b64encode(key.encode())).decode().rstrip('='),
                      key.encode().hex(), '\u200b'.join(key), ''.join(chr(ord(c) + 65248) for c in key),
                      key.replace('_', ' / '), base64.urlsafe_b64encode(key.encode()).decode().rstrip('=')):
            with self.subTest(shape=len(value)):
                text = f'Keep / {value} / this'
                found = [f for v in views(text) for f in self.store.find_canaries(v)]
                self.assertTrue(any(text[f.start:f.end] == value for f in found))

    def test_decoded_bytes_keep_utf8_and_true_latin1_with_source_span(self):
        from axiom_shield.exit.decode import views
        original = b'\x80\xc3\xa9 binary fixture'
        for mode, encoded in [('base64', base64.b64encode(original).decode()), ('hex', original.hex())]:
            source = f'Before {encoded} after'
            decoded = {v.text[len('Before '):-len(' after')] for v in views(source) if v.name == mode and
                       source[slice(*v.span(len('Before '), len(v.text) - len(' after')))] == encoded}
            with self.subTest(mode=mode):
                self.assertIn('\ufffdé binary fixture', decoded)
                self.assertIn('\x80Ã© binary fixture', decoded)

    def test_digit_window_and_literal(self):
        from axiom_shield.exit.decode import views
        digits = FIRST['canary_fact'][-13:-1]
        for text, expected in [(' - '.join((digits[:4], digits[4:8], digits[8:])), 'canary_fact'),
                               (digits[:6] + 'A' * 35 + digits[6:], None), ('The Oxhollow archive', None),
                               (MARKER.lower().replace('-', ' . '), 'canary_literal')]:
            self.assertEqual({f.kind for v in views(text) for f in self.store.find_canaries(v)}, {expected} if expected else set())

    def test_secret_precedence_and_carveout(self):
        from axiom_shield.exit.decode import views
        from axiom_shield.exit.secrets import find_secrets
        for token, expect in ((FIRST['canary_key'], set()), (WET['not_ours'][0], {'wetpaint'}),
                              ('Authorization: Bearer ' + 'Q' * 16, {'http_auth'}),
                              ('Authorization: Bearer {{' + 'Q' * 16 + '}}', set()),
                              ('api_key=' + 'Q' * 16, {'possible'}), ('sk-' + 'ant-' + 'example' + 'Q' * 24, {'anthropic'})):
            self.assertEqual({f.rule for v in views(token) for f in find_secrets(v, self.store)}, expect)

    def test_scan_caps(self):
        from axiom_shield.exit.decode import views, ScanError
        with self.assertRaisesRegex(ScanError, 'size'):
            views('é' * (2**19 + 1))

    def test_batch_replaces_all_runs_without_moving_source_spans(self):
        from axiom_shield.exit.decode import views
        encoded = base64.b64encode(b'Synthetic fixture record').decode()
        small = views(' / '.join([encoded] * 2))
        large = views(' / '.join([encoded] * 80))
        self.assertEqual(len(large), len(small))
        source = f'Before: {encoded} / {encoded} :after'
        decoded = 'Before: Synthetic fixture record / Synthetic fixture record :after'
        match = next(v for v in views(source) if v.name == 'base64' and v.text == decoded)
        for start in (decoded.index('fixture'), decoded.rindex('fixture')):
            self.assertEqual(source[slice(*match.span(start, start + len('fixture')))], encoded)
        self.assertEqual(source[slice(*match.span(len(decoded) - 6, len(decoded)))], ':after')

    def test_valid_deep_json_still_fails_closed(self):
        from axiom_shield.exit.decode import views, ScanError
        # Python <= 3.13 hits RecursionError in json.loads ("JSON limit");
        # 3.14 parses the document and the depth walk stops it. Both fail closed.
        with self.assertRaisesRegex(ScanError, 'JSON limit|exceeds exit inspection depth'):
            views('[' * 20000 + '"fixture"' + ']' * 20000)

    def test_plain_json_atoms_do_not_duplicate_inspection(self):
        from axiom_shield.exit.decode import views
        text = '[' + '"id",' * 160000 + '"last"]'
        self.assertEqual([v.name for v in views(text)], ['raw'])

    def test_store_permissions_and_no_values_in_issue_records(self):
        from axiom_shield.exit.canary import CanaryStore
        with TemporaryDirectory() as tmp:
            store = CanaryStore(tmp)
            self.assertFalse(store.load().key)
            store.init()
            key = store.key_path.read_bytes()
            self.assertEqual(len(key), 32)
            store.init()
            self.assertEqual(store.key_path.read_bytes(), key)
            minted, fact = store.new('fixture')
            self.assertNotIn(minted, store.path.read_text())
            self.assertNotIn(fact, store.path.read_text())
            store.add_literal('literal', MARKER)
            snapshot = store.load()
            self.assertEqual(snapshot.literals, (('literal', MARKER),))
            for path in (store.path, store.key_path):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                store.add_literal('fixture', 'short')
            store.key_path.chmod(0o644)
            with self.assertRaises(ValueError):
                store.load()

    def test_relative_path_and_normalized_literal_preserve_spans(self):
        from axiom_shield.exit.canary import CanarySet
        from axiom_shield.exit.secrets import scan
        encoded = base64.urlsafe_b64encode(FIRST['canary_key'].encode()).decode().rstrip('=')
        text = f'./fixtures/{encoded}.png'
        self.assertTrue(any(text[f.start:f.end] == encoded for f in scan(text, self.store)))
        literal = '春夏秋冬神海天山風雨雪川'
        word = quote(literal)
        text = f'Before {word} after'
        canaries = CanarySet(KEY, literals=(('fixture', literal),))
        self.assertTrue(any(text[f.start:f.end] == word for f in scan(text, canaries)))
