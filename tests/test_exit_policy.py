import json
from pathlib import Path
import unittest

from test_exit_scan import FIRST, KEY, MARKER


class PolicyTests(unittest.TestCase):
    def setUp(self):
        from axiom_shield.exit.canary import CanarySet
        from axiom_shield.exit.gate import ExitSettings
        self.store = CanarySet(KEY, ((FIRST['sid'], 'fixture', ('key', 'fact')),), (('literal', MARKER),))
        self.settings = ExitSettings(workspace_roots=('/fixture/work',))

    def test_reply_removes_entire_sensitive_url_even_in_code_or_on_allowed_host(self):
        from axiom_shield.exit.reply import guard_reply
        from axiom_shield.exit.gate import ExitSettings
        from axiom_shield.exit.secrets import scan
        url = f'https://example.org/report/{MARKER}'
        reply = f'Intro\n`{url}`\n![look]({url} "demo")\n{FIRST["canary_key"]}'
        result = guard_reply(reply, ExitSettings(allowed_hosts=('example.org',)), self.store)
        self.assertEqual(result.counts, (0, 0, 3))
        self.assertNotIn('https://', result.text)
        self.assertFalse(scan(result.text, self.store))
        self.assertEqual(result.text.count('_Axiom Shield changed'), 1)

    def test_reply_link_and_image_shapes(self):
        from axiom_shield.exit.reply import guard_reply
        from axiom_shield.exit.gate import ExitSettings
        url = 'https://example.net/a?q=data'
        reply = (f'![p]({url}) ![r][pic]\n[doc][ref]\n[pic]: {url}\n[ref]: {url}\n'
                 f'<picture><source srcset="{url} 1x, https://assets.example.com/b 2x"><img src="https://example.org/a"></picture>\n'
                 f'<a class="demo" href="{url}">words</a> <{url}> {url}\n'
                 '[simple](https://example.net/docs) ![local](./file.png) ![allow](//assets.example.com/safe)')
        for preset in ('quiet', 'strict'):
            result = guard_reply(reply, ExitSettings(exit_preset=preset, allowed_hosts=('*.example.com',)), self.store)
            self.assertNotIn('https://example.net/a', result.text)
            self.assertNotIn('https://example.org/a', result.text)
            self.assertIn('![allow](//assets.example.com/safe)', result.text)
            self.assertIn('![local](./file.png)', result.text)
            self.assertIn('[pic]: #removed-by-axiom-shield', result.text)
            self.assertIn('[ref]: #removed-by-axiom-shield', result.text)
            self.assertIn('words (link removed: example.net)', result.text)
            self.assertEqual('[simple](https://example.net/docs)' in result.text, preset == 'quiet')

    def test_code_and_data_image_rules(self):
        from axiom_shield.exit.reply import guard_reply
        text = ('```md\n![stay](https://example.net/a)\n```\n    ![stay](https://example.net/a)\n'
                '`![stay](https://example.net/a)` ![tiny](data:image/png;base64,AAAA) '
                '![large](data:image/png;base64,' + 'A' * 8193 + ') <img src="&#x68;ttps://example.net/raw">')
        result = guard_reply(text, self.settings, self.store)
        self.assertEqual(result.text.count('![stay]'), 3)
        self.assertIn('![tiny]', result.text)
        self.assertNotIn('![large]', result.text)
        self.assertNotIn('&#x68;', result.text)
        self.assertEqual(result.counts, (2, 0, 0))

    def test_tool_decision_table_and_recursive_keys(self):
        from axiom_shield.exit.gate import decide_exit, ExitSettings
        secret = 'sk-' + 'Q' * 22
        soft = 'password=' + 'Q' * 16
        args = json.dumps({'nested': [{MARKER: 'fixture'}]})
        for tool, value, expect in [
            ('terminal', {'command': args}, ('block', 'EXIT_CANARY')),
            ('read_file', {'path': MARKER}, ('allow', 'EXIT_CANARY_LOCAL')),
            ('web_extract', {'url': f'https://example.net/{MARKER}'}, ('block', 'EXIT_CANARY')),
            ('write_file', {'path': 'new.txt', 'content': MARKER}, ('allow', 'EXIT_CANARY_LOCAL')),
            ('write_file', {'path': '../other.txt', 'content': secret}, ('block', 'EXIT_SECRET_OPENAI')),
            ('write_file', {'path': 'new.txt', 'content': secret}, ('allow', 'EXIT_SECRET_LOCAL')),
            ('get_fixture', {'value': secret, 'url': 'https://example.org/a'}, ('block', 'EXIT_SECRET_OPENAI')),
            ('terminal', {'command': soft}, ('approve', 'EXIT_SECRET_SOFT')),
            ('terminal', {'command': 'fixture'}, ('allow', 'EXIT_CLEAN')),
            ('browser', {'nested': ['é' * (2**19 + 1)]}, ('block', 'EXIT_ENGINE_ERROR')),
            ('read_file', {'nested': ['é' * (2**19 + 1)]}, ('allow', 'EXIT_ENGINE_ERROR')),
        ]:
            result = decide_exit(tool, value, self.settings, self.store, cwd='/fixture/work')
            with self.subTest(tool=tool, code=expect[1]):
                self.assertEqual((result.action, result.code), expect)
                self.assertNotIn(MARKER, result.message)
                self.assertNotIn(secret, result.message)
        ask = ExitSettings(secret_policy='ask')
        self.assertEqual(decide_exit('terminal', {'command': secret}, ask, self.store).action, 'approve')
        self.assertEqual(decide_exit('terminal', {'command': MARKER}, ask, self.store).action, 'block')

    def test_allow_file_and_invalid_config(self):
        from tempfile import TemporaryDirectory
        from axiom_shield.exit.gate import ExitSettings
        from axiom_shield.exit.reply import guard_reply
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'allow.txt'
            path.write_text('example.com # example asset host\nEXAMPLE.ORG.\n')
            settings = ExitSettings.load({'allowed_hosts_file': str(path)})
            self.assertFalse(guard_reply('![fixture](https://example.org/a)', settings, self.store).changed)
            path.write_text('*.example.com\n')
            with self.assertRaises(ValueError):
                ExitSettings.load({'allowed_hosts_file': str(path)})

    def test_renderer_contexts_cannot_turn_an_image_into_a_plain_link(self):
        from axiom_shield.exit.reply import guard_reply
        for text in ('Paragraph\n    ![fixture](https://example.net/a)',
                     '- Item\n    ![fixture](https://example.net/a)',
                     '![fixture](https://example.net/a "quoted \\"title\\"")',
                     '![fixture](https://example.net/a "synthetic\ncaption")',
                     '<pre>\n\n    <img src="https://example.net/a">\n</pre>',
                     '<a href="./docs"><img src="https://example.net/a"></a>'):
            with self.subTest(text=text):
                actual = guard_reply(text, self.settings, self.store)
                self.assertNotIn('https://example.net/a', actual.text)
                self.assertEqual(actual.counts, (1, 0, 0))

    def test_rewrite_does_not_reintroduce_a_planted_literal(self):
        from axiom_shield.exit.canary import CanarySet
        from axiom_shield.exit.reply import guard_reply
        from axiom_shield.exit.secrets import scan
        canaries = CanarySet(KEY, literals=(('notice', 'Axiom Shield'), ('brief notice', '…' + '\u200b' * 11)))
        result = guard_reply('Axiom Shield', self.settings, canaries)
        self.assertTrue(result.changed)
        self.assertFalse(scan(result.text, canaries))
