import json
import hashlib
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from axiom_shield.taint import gate
from axiom_shield.taint.hosts import hosts_of, normalize_host
from axiom_shield.taint.sources import SourceContext, is_source, trusted_kanban
from axiom_shield.taint.state import TaintState
from axiom_shield.vendor.standing_policy import classify

ROOT = Path(__file__).resolve().parents[1]


class PolicyTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.cwd = self.base / 'work'
        self.cwd.mkdir()
        (self.cwd / 'link').symlink_to(self.base, target_is_directory=True)
        self.settings = gate.Settings()
        self.ctx = SourceContext(self.settings, str(self.cwd))
        self.state = TaintState().session('fixture', str(self.cwd))

    def source(self, tool, args=None, provenance=None):
        ctx = SourceContext(self.settings, str(self.cwd), provenance)
        value = is_source(tool, args or {}, ctx)
        return value.kind if value else None

    def test_vendor_hashes(self):
        records = re.findall(r'^\| `([^`]+)` .* \| `([0-9a-f]{64})` \|$',
                             (ROOT / 'VENDOR.md').read_text(), re.M)
        self.assertEqual(len(records), 2)
        for path, expected in records:
            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), expected)

    def test_source_table(self):
        self.settings = gate.Settings(trusted_mcp_servers=('curated',), trusted_toolsets=('curated',),
                                      extra_sources=('fixture_*',))
        for tool in ('web_search', 'web_extract', 'x_search', 'browser_navigate', 'browser_exec',
                     'browser_cdp', 'computer_use'):
            self.assertEqual(self.source(tool), 'web')
        for tool, field in [('vision_analyze', 'image_url'), ('video_analyze', 'video_url')]:
            self.assertEqual(self.source(tool, {field: 'https://example.com/'}), 'web')
            self.assertEqual(self.source(tool, {field: 'www.example.com/media'}), 'web')
            self.assertIsNone(self.source(tool, {field: './media.fixture'}))
            self.assertIsNone(self.source(tool, {field: 'media.fixture'}))
            self.assertIsNone(self.source(tool, {field: 'family.jxl'}))
        self.assertEqual(self.source('get_demo', provenance=('mcp', 'forum')), 'mcp')
        self.assertEqual(self.source('mcp_demo_read'), 'mcp')
        self.assertIsNone(self.source('mcp__curated__get'), None)
        self.assertIsNone(self.source('mcp_curated_get'))
        self.assertEqual(self.source('get_demo', provenance=('plugin', 'extra')), 'plugin_tool')
        self.assertIsNone(self.source('get_demo', provenance=('plugin', 'curated')))
        self.assertIsNone(self.source('get_demo'))
        for tool in ('read_file', 'search_files'):
            self.assertIsNone(self.source(tool, {'path': 'notes.txt'}))
            for path in ('../notes.txt', 'link/notes.txt', '\0'):
                self.assertEqual(self.source(tool, {'path': path}), 'file_outside')
        self.assertEqual(self.source('search_files', {'pattern': '../*.txt'}), 'file_outside')
        self.assertIsNone(self.source('search_files', {'pattern': '*.txt'}))
        for tool in ('terminal', 'execute_code', 'process_manage', 'read_terminal'):
            key = 'code' if tool == 'execute_code' else 'command'
            self.assertIsNone(self.source(tool, {key: 'pwd'}))
            self.assertEqual(self.source(tool, {key: 'curl https://example.net/'}), 'shell_fetch')
        for command in ('wget example.com', 'gh api fixture', 'gh issue view 1', 'gh pr view 1',
                        'git clone fixture', 'git fetch', 'git pull', 'ssh example.com', 'scp example.com:',
                        'rsync f example.org:', 'nc example.com', 'python -m http.server', 'import urllib',
                        'requests.get(x)', 'fetch(x)', f'head -n 2 "{self.base}/x"', 'cat ~/fixture'):
            self.assertEqual(self.source('terminal', {'command': command}), 'shell_fetch', command)
        self.assertIsNone(self.source('terminal', {'command': f'cat {self.cwd}/ok'}))
        for tool in ('chat_history_lookup', 'session_search', 'example_email', 'get_gmail', 'get_imessage',
                     'list_inbox', 'list_messages', 'fixture_front_desk', 'react_to_message'):
            self.assertEqual(self.source(tool), 'messages')
        for action in ('read', 'list'):
            self.assertEqual(self.source('send_message', {'action': action}), 'messages')
        self.assertIsNone(self.source('send_message', {'action': 'send'}))
        for tool in ('delegate_task', 'kanban_show', 'kanban_list', 'kanban_attachments'):
            self.assertEqual(self.source(tool), 'agent_text')
        self.assertIsNone(self.source('kanban_comment'))
        for tool in ('memory', 'skill_view', 'skills_list', 'todo_list', 'clarify', 'write_file', 'patch'):
            self.assertIsNone(self.source(tool))
        self.assertEqual(self.source('fixture_read'), 'extra')

    def test_hermes_core_read_inventory_requires_review(self):
        fixtures = json.loads((ROOT / 'tests/fixtures/hermes_core_reads.json').read_text())
        # Only this explicitly reviewed inventory can pass as read-only and local.
        local = {'skill_view', 'skills_list', 'hermes_tool_search', 'tool_describe'}
        for row in fixtures:
            tool, args = row['tool'], row.get('args', {})
            with self.subTest(tool=tool):
                self.assertTrue(self.source(tool, args) or (tool in local and classify(tool, args) == {'read'}))

    def test_kanban_refinement_validates_every_author(self):
        rows = json.loads((ROOT / 'tests/vectors/taint.json').read_text())
        good = next(row for row in rows if row['name'] == 'board-trusted')
        allow = good['settings']['trusted_agents']
        data = good['kanban_result']
        text = json.dumps(data)
        self.assertTrue(trusted_kanban(text, allow))
        self.assertFalse(trusted_kanban(text.replace('"task":', '"task": {}, "task":', 1), allow))
        self.assertFalse(trusted_kanban(data, ()))
        for bad in ('not JSON', [], {}, {'tasks': [data['task']]}, {**data, 'comments': 'fixture-owner'}):
            self.assertFalse(trusted_kanban(bad, allow))

    def test_host_normalization_and_limits(self):
        self.assertEqual(normalize_host('WWW.Example.NET.:443', 'https'), 'www.example.net')
        self.assertEqual(normalize_host('BÜCHER.example.com'), 'xn--bcher-kva.example.com')
        self.assertEqual(normalize_host('faß.example.com'), 'xn--fa-hia.example.com')
        self.assertEqual(normalize_host('fa\u034fß.example.com'), '<unparsed>')
        self.assertEqual(normalize_host('[2001:db8::1]:443', 'wss'), '[2001:db8::1]')
        self.assertEqual(normalize_host('example.net:8443'), 'example.net:8443')
        for value in ('[', 'example.com:99999', 'not a host', '', 'example.com/path', 'user@example.net'):
            self.assertEqual(normalize_host(value), '<unparsed>')
        self.assertEqual(hosts_of('terminal', {'command': 'scp a user@example.com:/fixture; git@www.example.org:'}),
                         {'example.com', 'www.example.org'})
        self.assertEqual(hosts_of('terminal', {'command': 'ssh -p 2222 user@example.com; sftp user@example.net'}),
                         {'example.com', 'example.net'})
        self.assertEqual(hosts_of('web_extract', {'items': ['ftp://example.org:21/x', {'go': 'ws://example.com:80/'}],
                                                'broken': 'https://['}),
                         {'example.org', 'example.com', '<unparsed>'})
        self.assertEqual(hosts_of('web_search', {'query': 'https://example.com/'}), set())

    def test_scheme_less_web_fetches_follow_the_preset(self):
        self.state.note(is_source('web_search', {}, self.ctx))
        host = 'www.example.net'
        for tool in ('web_extract', 'get_webpage'):
            for tail in ('', '/?data=fixture'):
                for preset in gate.PRESETS:
                    with self.subTest(tool=tool, tail=tail, preset=preset):
                        verdict = gate.decide_taint(tool, {'url': host + tail}, self.state,
                                                    gate.Settings(preset=preset))
                        quiet_plain = preset == 'quiet' and tool == 'web_extract' and not tail
                        expected = ('allow', 'TAINTED_OK', ()) if quiet_plain else (
                            'approve', 'TAINTED_NEW_HOST', (host,))
                        self.assertEqual((verdict.action, verdict.code, verdict.new_hosts), expected)
                        self.assertEqual(verdict.hosts, (host,))

    def test_every_name_for_an_address_field_reaches_the_verdict(self):
        self.state.note(is_source('web_search', {}, self.ctx))
        for key in ('url', 'urls', 'uri', 'uris', 'link', 'links', 'address', 'addresses', 'host', 'hosts', 'domain', 'domains',
                    'website', 'websites', 'webpage', 'webpages', 'endpoint', 'endpoints', 'startUrl', 'page', 'pages', 'target', 'targets', 'items', 'server', 'servers', 'destination', 'destinations'):
            for value in ('www.example.net', ['www.example.net'], 'localhost:8080/docs', 'büro:8080'):
                with self.subTest(key=key, value=value):
                    verdict = gate.decide_taint('mcp__fetch__fetch', {key: value}, self.state, gate.Settings(preset='narrow'))
                    self.assertEqual((verdict.action, verdict.code), ('approve', 'TAINTED_NEW_HOST'))

    def test_scheme_less_destination_fields_and_whole_args(self):
        for key in ('url', 'uri', 'href', 'link', 'target'):
            self.assertEqual(hosts_of('browser_navigate', {key: 'WWW.example.net.:443/path'}), {'www.example.net'})
        self.assertEqual(hosts_of('get_webpage', 'example.net'), {'example.net'})
        self.assertEqual(hosts_of('web_extract', {'items': [{'page': 'example.net/?p=1'}]}), {'example.net'})
        self.assertEqual(hosts_of('web_extract', {'prompt': 'Summarize pages from example.net'}), set())
        self.assertEqual(hosts_of('web_extract', {'urls': ['bücher.example.net', 'xn--bcher-kva.example.net']}),
                         {'xn--bcher-kva.example.net'})
        self.assertEqual(hosts_of('web_search', {'query': 'example.net'}), set())
        self.assertEqual(hosts_of('terminal', {'url': 'example.net', 'command': 'cat example.net'}), set())
        self.assertEqual(hosts_of('read_file', {'path': 'example.net'}), set())
        self.assertEqual(hosts_of('web_extract', {'urls': ['example.net'] * 200}), {'example.net', '<unparsed>'})

    def test_the_search_for_addresses_stops_at_the_cap(self):
        from axiom_shield.taint import hosts
        seen = []
        real = hosts._URL

        class Counting:
            match, fullmatch = real.match, real.fullmatch

            def finditer(self, text):
                for item in real.finditer(text):
                    seen.append(item)
                    yield item

        with patch.object(hosts, '_URL', Counting()):
            self.assertIn('<unparsed>', hosts_of('terminal', {'command': 'https://example.net/ ' * 5000}))
        self.assertLessEqual(len(seen), 201)

    def test_shared_host_vectors(self):
        for item in json.loads((Path(__file__).parent / "vectors" / "hosts.json").read_text(encoding="utf-8")):
            with self.subTest(item=item["id"], args=item["args"]):
                self.assertEqual(sorted(hosts_of(item["tool"], item["args"])), item["hosts"])

    def test_free_text_fields_are_not_destinations(self):
        self.assertEqual(hosts_of('WebFetch', {'url': 'https://example.net/', 'prompt': 'Summarize.'}), {'example.net'})
        self.assertEqual(hosts_of('WebFetch', {'url': 'https://example.net/', 'prompt': '1.5'}), {'example.net'})
        self.assertEqual(hosts_of('vision_analyze', {'image_url': './photo.png', 'question': 'Count.'}), set())
        for key in ('prompt', 'question', 'query', 'text', 'instructions', 'message', 'description', 'title'):
            with self.subTest(key=key):
                self.assertEqual(hosts_of('web_extract', {key: 'example.org'}), set())
                self.assertEqual(hosts_of('web_extract', {key: 'Read https://example.org/a'}), {'example.org'})
        # A bare value must still be a dotted hostname after normalization.
        for value in ('Summarize.', 'Count。', 'localhost.'):
            with self.subTest(value=value):
                self.assertEqual(hosts_of('web_extract', {'page': value}), set())
                self.assertEqual(hosts_of('web_extract', {'url': value}), set())
        self.assertEqual(hosts_of('web_extract', {'page': 'example.net.'}), {'example.net'})
        self.assertEqual(hosts_of('web_extract', {'url': 'example.net'}), {'example.net'})

    def test_free_text_fields_do_not_ask_under_any_preset(self):
        self.state.note(is_source('web_search', {}, self.ctx))
        for preset in gate.PRESETS:
            settings = gate.Settings(preset=preset, allowed_hosts=('example.net',))
            for tool, args in (('web_extract', {'urls': ['https://example.net/'], 'prompt': 'Summarize.'}),
                               ('web_extract', {'urls': ['https://example.net/'], 'prompt': '1.5'}),
                               ('web_extract', {'urls': ['https://example.net/'], 'question': 'Count.'})):
                with self.subTest(preset=preset, args=args):
                    verdict = gate.decide_taint(tool, args, self.state, settings)
                    self.assertEqual((verdict.action, verdict.new_hosts), ('allow', ()))

    def test_unverifiable_web_destinations_are_not_quiet_exempt(self):
        self.state.note(is_source('web_search', {}, self.ctx))
        self.state.seen_hosts.update(('example.net', '<unparsed>'))
        settings = gate.Settings(preset='quiet')
        for value in ('example.net:bad', 'example..net', 'example.net/with space', 'https:/example.net',
                      'example.net.123', '//example.net', '[2001:db8::1]', 'https//example.net/path',
                      'https://example.net/a\x00b', 'example.xn--0/path', 'xn--0.example.net/path',
                      'xn----bga.example.net', 'xn----9fa.example.net', 'xn--a--b-bpa.example.net'):
            with self.subTest(value=value):
                verdict = gate.decide_taint('web_extract', {'urls': ['https://example.net', value]},
                                            self.state, settings)
                self.assertEqual((verdict.action, verdict.new_hosts), ('approve', ('<unparsed>',)))

    def test_host_extraction_caps_mark_destination_unparsed(self):
        value = 'https://example.com/'
        for _ in range(11):
            value = [value]
        self.assertEqual(hosts_of('web_extract', {'depth': value}), {'<unparsed>'})
        for count, expected in ((199, {'example.com'}), (200, {'example.com', '<unparsed>'}),
                                (201, {'example.com', '<unparsed>'})):
            self.assertEqual(hosts_of('web_extract', {'urls': ['https://example.com/'] * count}), expected)

    def test_settings_and_allowlist(self):
        self.assertEqual(gate.Settings.load({'allowed_hosts': ['*.EXAMPLE.com.']}).allowed_hosts, ('*.example.com',))
        for cfg in ({'preset': 'nope'}, {'taint_scope': None}, {'allowed_hosts': ['x y']}, {'trusted_agents': 'agent'},
                    {'workspace_roots': [None]}, {'modules': ['taint', 'other']}):
            with self.assertRaises(ValueError):
                gate.Settings.load(cfg)
        self.state.note(is_source('web_search', {}, self.ctx))
        cfg = gate.Settings.load({'allowed_hosts': ['*.example.com', 'example.net']})
        for name, code in [('a.example.com', 'TAINTED_OK'), ('example.com', 'TAINTED_NEW_HOST'),
                           ('example.net', 'TAINTED_OK'), ('example.net:8443', 'TAINTED_NEW_HOST')]:
            self.assertEqual(gate.decide_taint('web_extract', {'urls': [f'https://{name}/']}, self.state, cfg).code, code)

    def test_priority_local_write_quiet_and_errors(self):
        def decide(tool, args, settings=self.settings):
            return gate.decide_taint(tool, args, self.state, settings)
        self.assertEqual(decide('terminal', {'command': 'ls'}).code, 'CLEAN')
        self.state.note(is_source('web_search', {'query': 'marker'}, self.ctx))
        self.assertEqual(decide('terminal', {'command': 'git push; rm demo'}).code, 'TAINTED_SEND')
        self.assertEqual(decide('kanban_comment', {}).code, 'TAINTED_WRITE')
        self.assertEqual(decide('unknown_tool', {}).code, 'TAINTED_UNKNOWN')
        self.assertEqual(decide('write_file', {'path': 'notes'}).code, 'TAINTED_OK')
        self.assertEqual(decide('write_file', {'path': 'link/notes'}).code, 'TAINTED_WRITE')
        for payload, code in [('*** Update File: notes', 'TAINTED_OK'),
                              ('*** Update File: notes\n*** Add File: ../notes', 'TAINTED_WRITE'),
                              ('*** Delete File: notes', 'TAINTED_SCRUB')]:
            self.assertEqual(decide('patch', {'mode': 'patch', 'patch': payload}).code, code)
        quiet = gate.Settings(preset='quiet')
        self.assertEqual(decide('terminal', {'command': 'ls'}, quiet).code, 'TAINTED_OK')
        self.assertEqual(decide('terminal', {'command': 'curl https://example.net/'}, quiet).code, 'TAINTED_SHELL')
        for tail, code in [('page', 'TAINTED_OK'), ('page?', 'TAINTED_NEW_HOST'), ('page#', 'TAINTED_NEW_HOST'),
                           ('a' * 200, 'TAINTED_NEW_HOST')]:
            self.assertEqual(decide('web_extract', {'url': f'https://example.net/{tail}'}, quiet).code, code)
        result = decide('terminal', {'command': 'ls'})
        self.assertNotIn('marker', result.message)
        self.assertEqual(result.rule_key, 'axiom-shield:taint:TAINTED_SHELL:-')
        with patch.object(gate, 'hosts_of', side_effect=RuntimeError):
            self.assertEqual(decide('terminal', {}).code, 'TAINT_ENGINE_ERROR')
            self.assertEqual(decide('read_file', {}).code, 'TAINTED_OK')
            self.assertEqual(decide('write_file', {'path': 'notes'}).code, 'TAINTED_OK')
        with patch.object(gate, 'classify', side_effect=RuntimeError):
            self.assertEqual(decide('terminal', {}).code, 'TAINT_ENGINE_ERROR')

    def test_broad_workspace_roots_warn_once_and_allow_explicit_project(self):
        home = str(self.base)
        self.state.note(is_source('web_search', {}, self.ctx))
        file = str(self.cwd / 'notes')
        with patch.dict('os.environ', {'HOME': home}), self.assertLogs(level='WARNING') as records:
            for cwd in (home, '/', home):
                self.state.cwd = cwd
                ctx = SourceContext(self.settings, cwd)
                source = is_source('read_file', {'path': file}, ctx)
                self.assertEqual(source.kind if source else None, 'file_outside')
                self.assertEqual(gate.decide_taint('write_file', {'path': file}, self.state, self.settings).code, 'TAINTED_WRITE')
            explicit = gate.Settings(workspace_roots=(str(self.cwd),))
            self.assertEqual(gate.decide_taint('write_file', {'path': file}, self.state, explicit).code, 'TAINTED_OK')
        self.assertEqual(len(records.output), 1)

    def test_agent_config_write_checks_patch_and_resolved_path(self):
        self.state.note(is_source('web_search', {}, self.ctx))
        agents = self.cwd / 'AGENTS.md'
        agents.write_text('Fixture')
        (self.cwd / 'notes').symlink_to(agents)
        for tool, args in [('write_file', {'path': 'notes'}), ('patch', {'mode': 'patch', 'patch': '*** Update File: AGENTS.md'}),
                           ('write_file', {'path': 'sub/CLAUDE.md'})]:
            self.assertEqual(gate.decide_taint(tool, args, self.state, self.settings).code, 'TAINTED_WRITE')

    def test_narrow_unverifiable_direct_write_holds(self):
        self.state.note(is_source('web_search', {}, self.ctx))
        settings = gate.Settings(preset='narrow')
        (self.cwd / 'unresolved').symlink_to('unresolved')
        (self.cwd / 'dangling').symlink_to('missing')
        for name in ('unresolved', 'dangling'):
            with self.subTest(name=name):
                self.assertEqual(gate.decide_taint('write_file', {'path': name}, self.state, settings).code, 'TAINT_ENGINE_ERROR')

    def test_state_lru_turns_and_source_cap(self):
        states = TaintState(limit=2)
        first = states.session('a', str(self.cwd))
        second = states.session('b', str(self.cwd))
        self.assertIs(first, states.session('a', '/other'))
        states.session('c', str(self.cwd))
        self.assertIsNot(second, states.session('b', str(self.cwd)))
        self.assertEqual(first.cwd, str(self.cwd))
        first.start_turn('1', 'turn')
        first.seen_hosts.add('example.com')
        first.note(is_source('kanban_show', {}, self.ctx), 'pending')
        for i in range(23):
            first.note(is_source('web_search', {'n': i}, self.ctx))
        self.assertTrue(first.tainted)
        self.assertEqual(first.sources_total, 24)
        self.assertEqual(len(first.sources), 20)
        self.assertEqual(first.sources[0].tool, 'kanban_show')
        first.refine('pending', True)
        self.assertEqual(first.sources[0].tool, 'web_search')
        self.assertEqual(first.sources_total, 23)
        first.start_turn('1', 'turn')
        self.assertTrue(first.tainted)
        first.start_turn('2', 'session')
        self.assertTrue(first.tainted)
        first.start_turn('3', 'turn')
        self.assertFalse(first.tainted)
        self.assertEqual(first.seen_hosts, {'example.com'})
        first.refine('absent', False)
        first.note(is_source('kanban_show', {}, self.ctx), 'trial')
        first.refine('trial', False)
        self.assertEqual(first.sources_total, 1)
        self.assertTrue(first.tainted)
