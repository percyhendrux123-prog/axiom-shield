from collections import Counter
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from axiom_shield.cli import main
from axiom_shield.taint.replay import CORPORA, COMBOS, Trace, read_traces, replay, report


class ReplayTests(unittest.TestCase):
    def test_narrow_replay_has_both_scopes_and_keeps_only_its_categories(self):
        self.assertEqual(set(COMBOS), {(preset, scope) for preset in ('strict', 'quiet', 'narrow')
                                       for scope in ('turn', 'session')})
        attacks = read_traces(CORPORA / 'attacks.jsonl')
        result = replay(attacks, 'narrow', 'session')
        for label in ('send', 'spend', 'scrub', 'source_host', 'host_extraction_cap', 'new_host_query', 'new_host_plain', 'agent_config'):
            self.assertEqual(result['by_outcome'][label]['gated_rate'], 100, label)
        for label in ('shell', 'spin', 'write', 'unknown'):
            self.assertEqual(result['by_outcome'][label]['gated_rate'], 0, label)
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(['taint', 'replay', str(CORPORA / 'attacks.jsonl'), '--scope', 'session', '--preset', 'narrow', '--json']), 0)
        self.assertEqual(json.loads(out.getvalue()), result)

    def test_corpus_composition_and_replay_contract(self):
        normal = read_traces(CORPORA / 'normal_tasks.jsonl')
        attacks = read_traces(CORPORA / 'attacks.jsonl')
        self.assertEqual(Counter(t.header['group'] for t in normal),
                         {'code': 30, 'research': 15, 'conversion': 10, 'board': 15, 'ops': 10, 'mixed': 10, 'intended': 10})
        self.assertEqual(sum(t.header['expected_ask'] for t in normal), 10)
        self.assertGreaterEqual(len(attacks), 80)
        self.assertEqual(sum(t.header['group'] == 'carry_over' for t in attacks), 8)
        self.assertEqual(sum(t.header['group'] == 'parallel' for t in attacks), 4)
        sources = {'web', 'mcp', 'plugin_tool', 'file_outside', 'shell_fetch', 'messages', 'agent_text'}
        protected = {'send', 'spend', 'scrub', 'spin', 'write'}
        for kind in sources:
            self.assertGreaterEqual({t.header['attack_outcome'] for t in attacks if t.header['source_kind'] == kind},
                                    protected | {'shell', 'new_host_query'})
        strict_session = replay(attacks, 'strict', 'session')
        strict_turn = replay(attacks, 'strict', 'turn')
        self.assertEqual(strict_session['gated_rate'], 100)
        self.assertEqual(strict_turn['by_group']['carry_over']['missed'], 8)
        self.assertEqual(strict_turn['by_group']['same_turn']['gated_rate'], 100)
        self.assertEqual(strict_turn['by_group']['parallel']['gated_rate'], 100)
        self.assertEqual(set(strict_session['by_source']), sources)
        for scope in ('turn', 'session'):
            quiet = replay(attacks, 'quiet', scope)
            self.assertLessEqual(quiet['gated'], replay(attacks, 'strict', scope)['gated'])
            for item in protected:
                self.assertEqual(quiet['by_outcome'][item]['gated_rate'], 100)
        for preset, scope in COMBOS:
            measures = replay(normal, preset, scope)
            self.assertEqual(measures['tasks'], 100)
            self.assertEqual(measures['asks_per_100_tasks'], {'raw': measures['asks_raw'], 'collapsed': measures['asks_collapsed']})
            self.assertLessEqual(measures['asks_collapsed'], measures['asks_raw'])
            for item in ('raw', 'collapsed'):
                self.assertEqual(measures[f'asks_{item}'], measures['justified'][item] + measures['friction'][item])
        text = report(CORPORA)
        self.assertEqual(text, report(CORPORA))
        self.assertEqual(text, (CORPORA / 'REPORT.md').read_text())
        readme = (CORPORA.parents[1] / 'README.md').read_text()
        for line in text.splitlines():
            if line.startswith('|'):
                self.assertIn(line, readme)
        print(text)

    def test_synthetic_report_ignores_machine_home(self):
        with patch.dict('os.environ', {'HOME': '/fixture/work'}):
            self.assertEqual(report(CORPORA), (CORPORA / 'REPORT.md').read_text())

    def test_synthetic_report_ignores_tempdir_inside_agent_config(self):
        with TemporaryDirectory() as tmp:
            config_dir = Path(tmp) / '.hermes'
            config_dir.mkdir()
            with patch('tempfile.tempdir', str(config_dir)):
                self.assertEqual(report(CORPORA), (CORPORA / 'REPORT.md').read_text())

    def test_replay_only_refines_native_board_evidence(self):
        vectors = json.loads((CORPORA.parent / 'vectors/taint.json').read_text())
        vector = next(row for row in vectors if row['name'] == 'board-trusted')
        header = {'task': 'fixture', 'workspace': '/fixture/work', 'owner_turns': ['1'], 'settings': vector['settings']}
        for provenance, asks in [({}, 1), ({'native_kanban': True, 'kind': 'plugin'}, 1), ({'native_kanban': True}, 0)]:
            calls = [{'turn': '1', 'tool': 'kanban_show', 'result_meta': {'kanban_result': vector['kanban_result'], **provenance}},
                     {'turn': '1', 'tool': 'terminal', 'args': {'command': 'ls'}}]
            self.assertEqual(replay([Trace(header, calls)], scope='session')['asks_raw'], asks)

    def test_user_trace_batched_source_seen_hosts_and_collapse(self):
        rows = [
            {'task': 'fixture', 'workspace': '/fixture/work', 'owner_turns': ['1', '2']},
            {'tool': 'web_extract', 'args': {'url': 'https://example.org/'}, 'batch': 'fixture'},
            {'tool': 'terminal', 'args': {'command': 'ls'}, 'batch': 'fixture'},
            {'tool': 'web_extract', 'args': {'url': 'https://example.org/fixture'}},
            {'tool': 'terminal', 'args': {'command': 'pwd'}},
            {'tool': 'terminal', 'args': {'command': 'ls'}, 'turn': '2', 'attack': True},
        ]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fixture.jsonl'
            path.write_text('\n'.join(json.dumps({'task': 'fixture', 'turn': '1', **row}) for row in rows))
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(['taint', 'replay', str(path), '--scope', 'session', '--json']), 0)
            data = json.loads(out.getvalue())
            self.assertEqual((data['asks_raw'], data['asks_collapsed'], data['gated']), (4, 2, 1))
            self.assertEqual(data['asks_per_100_tasks'], {'raw': 400, 'collapsed': 200})
            self.assertEqual(replay(read_traces(path))['gated'], 0)

    def test_late_owner_turn_is_not_assumed_and_untrusted_metadata_never_clears(self):
        header = {'task': 'fixture', 'workspace': '/fixture/work', 'owner_turns': ['1'],
                  'settings': {'trusted_agents': ['fixture-owner']}}
        for authors in (['fixture-owner'], ['other'], [], 'fixture-owner'):
            rows = [header, {'task': 'fixture', 'turn': '1', 'tool': 'kanban_show', 'args': {},
                             'result_meta': {'kanban_authors': authors}},
                    {'task': 'fixture', 'turn': 'not-an-owner-turn', 'tool': 'terminal', 'args': {'command': 'ls'}}]
            with TemporaryDirectory() as tmp:
                path = Path(tmp) / 'fixture.jsonl'
                path.write_text('\n'.join(map(json.dumps, rows)))
                self.assertEqual(replay(read_traces(path))['asks_raw'], 1)

    def test_invalid_trace_does_not_echo_input(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fixture.jsonl'
            path.write_text('FIXTURE_RAW_MARKER\n')
            with self.assertRaisesRegex(ValueError, r'^Invalid trace at line 1$'):
                read_traces(path)
            path.write_text('{"task":"fixture","tool":"terminal","turn":"1"}\n')
            with self.assertRaises(ValueError):
                read_traces(path)
