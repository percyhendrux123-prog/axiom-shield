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
            self.assertIsNone(self.source(tool, {field: 'media.fixture'}))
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
        data = dict(created_by='owner', comments=[dict(author='agent')], parents=[dict(assignee='owner')])
        allow = ('owner', 'agent')
        self.assertTrue(trusted_kanban(json.dumps(data), allow))
        self.assertTrue(trusted_kanban(dict(task={'created_by': 'owner'}, comments=[], parents=[]), allow))
        self.assertTrue(trusted_kanban({'tasks': [data]}, allow))
        self.assertFalse(trusted_kanban({'task': dict(data, comments=[{'author': 'other'}]), 'comments': []}, allow))
        self.assertFalse(trusted_kanban({'task': dict(data, tasks=[{'created_by': 'other'}])}, allow))
        self.assertFalse(trusted_kanban({'tasks': [data], 'comments': [{'author': 'other'}]}, allow))
        self.assertFalse(trusted_kanban(dict(data, parents=[{'assignee': 'other'}], parent_handoffs=[]), allow))
        self.assertFalse(trusted_kanban('{"created_by":"other","created_by":"owner","comments":[],"parents":[]}', allow))
        self.assertFalse(trusted_kanban(data, ()))
        for bad in ('not JSON', [], {}, dict(data, parents=[{}]), dict(data, comments=[{'author': 'other'}]),
                    dict(data, created_by='other'), {'tasks': []}, dict(data, comments='owner')):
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
