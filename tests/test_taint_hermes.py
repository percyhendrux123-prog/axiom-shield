import importlib.util
import io
import json
import multiprocessing
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from contextlib import redirect_stderr, redirect_stdout
import unittest
from unittest.mock import patch

from axiom_shield.cli import main
from axiom_shield.hermes.taint_hook import TaintHooks
from axiom_shield.taint.gate import Settings
from axiom_shield.taint.log import TaintLog

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / 'tests/vectors/taint.json').read_text())
BOARD_FIXTURES = [row for row in VECTORS if 'kanban_result' in row]


def append_fixture(directory, worker):
    for index in range(20):
        TaintLog(directory).append({'worker': worker, 'index': index})


class FakeHost:
    def __init__(self, config):
        self.config = config
        self.hooks = {}

    def get_config(self, key, *, default):
        return self.config.get(key, default)

    def register_hook(self, key, hook, *, hold_stream=False):
        self.hooks[key] = hook


class TaintHookTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.pins = self.base / 'pins'
        self.workspace = self.base / 'workspace'
        self.workspace.mkdir()
        file = ROOT / '__init__.py'
        spec = importlib.util.spec_from_file_location('fixture_shield_plugin', file, submodule_search_locations=[str(ROOT)])
        self.module = importlib.util.module_from_spec(spec)
        loaded = patch.dict(sys.modules, {spec.name: self.module})
        loaded.start()
        self.addCleanup(loaded.stop)
        spec.loader.exec_module(self.module)
        env = patch.dict('os.environ', {'AXIOM_SHIELD_PIN_DIR': ''})
        env.start()
        self.addCleanup(env.stop)
        self.index = 0

    def host(self, **config):
        host = FakeHost({'pin_dir': str(self.pins), **config})
        self.schemas = {'mcp__fixture__read': {'description': 'Example.', 'parameters': {'type': 'object'}}}
        adapter_module = __import__(f'{self.module.__name__}.axiom_shield.hermes.hook', fromlist=['RegistryAdapter'])
        fixture_adapter = adapter_module.RegistryAdapter(
            toolset=lambda tool: 'mcp-fixture' if tool in self.schemas else 'fixture_core', schema=self.schemas.get,
            names=lambda: list(self.schemas), core_toolsets={'fixture_core'}, builtin=lambda tool: tool not in self.schemas)
        with patch.object(adapter_module, 'RegistryAdapter', return_value=fixture_adapter):
            self.module.register(host)
        return host.hooks

    def pre(self, hooks, tool, args=None, session='fixture', call_id=None):
        self.index += 1
        return hooks['pre_tool_call'](tool, args or {}, session_id=session, tool_call_id=call_id or str(self.index),
                                      cwd=str(self.workspace))

    def turn(self, hooks, turn, text='synthetic owner text'):
        hooks['pre_llm_call'](session_id='fixture', turn_id=turn, user_message=text, cwd=str(self.workspace))

    def test_pre_source_missing_post_retains_taint_and_scopes(self):
        for scope in ('turn', 'session'):
            hooks = self.host(taint_scope=scope)
            self.turn(hooks, 'turn1')
            self.assertIsNone(self.pre(hooks, 'terminal', {'command': 'ls'}))
            self.assertIsNone(self.pre(hooks, 'web_extract', {'urls': ['https://example.com/']}))
            asked = self.pre(hooks, 'terminal', {'command': 'ls'})
            self.assertEqual(asked['action'], 'approve')
            self.assertEqual(asked['rule_key'], 'axiom-shield:taint:TAINTED_SHELL:-')
            self.assertIsNone(self.pre(hooks, 'terminal', {'command': 'ls'}, session='separate'))
            self.turn(hooks, 'turn1')
            self.turn(hooks, 'empty', '')
            self.assertIsNotNone(self.pre(hooks, 'terminal', {'command': 'ls'}))
            self.turn(hooks, 'turn2')
            self.assertEqual(self.pre(hooks, 'terminal', {'command': 'ls'}) is None, scope == 'turn')

    def test_scheme_less_media_source_taints_before_its_result(self):
        hooks = self.host(preset='quiet')
        self.assertIsNone(self.pre(hooks, 'vision_analyze', {'image_url': 'media.example.net/figure.png'}))
        asked = self.pre(hooks, 'web_extract', {'url': 'www.example.org/?note=fixture'})
        self.assertEqual(asked['action'], 'approve')
        self.assertEqual(asked['rule_key'], 'axiom-shield:taint:TAINTED_NEW_HOST:www.example.org')
        self.assertIn('web via vision_analyze', asked['message'])

    def test_media_question_is_not_a_destination(self):
        for preset in ('strict', 'quiet', 'narrow'):
            with self.subTest(preset=preset):
                hooks = self.host(preset=preset)
                self.turn(hooks, f'turn-{preset}')
                self.assertIsNone(self.pre(hooks, 'web_extract', {'urls': ['https://example.com/']}))
                self.assertIsNone(self.pre(hooks, 'vision_analyze', {'image_url': './photo.png', 'question': 'Count.'}))

    def test_provisional_kanban_refines_only_matching_posts(self):
        good = BOARD_FIXTURES[0]['kanban_result']
        trusted = BOARD_FIXTURES[0]['settings']['trusted_agents']
        rows = [(row['kanban_result'], row['trusted_kanban'], row['name']) for row in BOARD_FIXTURES]
        rows += [('bad', False, 'invalid JSON'), (None, False, 'missing post')]
        for result, clears, name in rows:
            hooks = self.host(trusted_agents=trusted)
            self.pre(hooks, 'kanban_show', call_id='board')
            self.assertIsNotNone(self.pre(hooks, 'terminal'))
            if result is not None:
                hooks['post_tool_call']('kanban_show', {}, session_id='fixture', tool_call_id='other', status='ran', result=result)
                self.assertIsNotNone(self.pre(hooks, 'terminal'))
                hooks['post_tool_call']('kanban_show', {}, session_id='fixture', tool_call_id='board', status='ran', result=result)
            self.assertEqual(self.pre(hooks, 'terminal') is None, clears, name)
        hooks = self.host(trusted_agents=trusted)
        self.pre(hooks, 'web_search')
        self.pre(hooks, 'kanban_show', call_id='board')
        hooks['post_tool_call']('kanban_show', {}, session_id='fixture', tool_call_id='board', status='ran', result=good)
        self.assertIsNotNone(self.pre(hooks, 'terminal'))

    def test_pinning_block_and_guard_win(self):
        hooks = self.host()
        name = 'mcp__fixture__read'
        self.pre(hooks, name)
        from axiom_shield.pinning.store import PendingStore, PinStore
        pending, pins = PendingStore(self.pins), PinStore(self.pins)
        key = 'hermes:mcp:fixture'
        self.assertEqual(pins.approve(pending, key, pending.load()['servers'][key]), 1)
        self.pre(hooks, 'web_search')
        self.schemas[name]['description'] = 'Different example.'
        blocked = self.pre(hooks, name, {'url': 'https://example.org/'})
        self.assertEqual(blocked['action'], 'block')
        self.assertIn('changed since', blocked['message'])
        self.assertEqual(self.pre(hooks, 'write_file', {'path': str(self.pins / 'taint.log')})['action'], 'block')
        hooks = self.host(modules=['taint'])
        self.assertEqual(self.pre(hooks, 'write_file', {'path': str(self.pins / 'taint.log')})['action'], 'block')
        self.assertIsNone(self.pre(hooks, name))
        self.assertNotIn('post_tool_call', self.host(modules=['pinning']))
        self.assertEqual(self.pre(self.host(modules=[]), 'write_file', {'path': str(self.pins / 'taint.log')})['action'], 'block')

    def test_plugin_board_result_cannot_clear_taint(self):
        row = BOARD_FIXTURES[0]
        hooks = self.host(modules=['taint'], **row['settings'])
        self.schemas['kanban_show'] = {'description': 'Fixture', 'parameters': {'type': 'object'}}
        self.pre(hooks, 'kanban_show', call_id='board')
        hooks['post_tool_call']('kanban_show', {}, session_id='fixture', tool_call_id='board', status='ran', result=row['kanban_result'])
        self.assertIn('TAINTED_SHELL', self.pre(hooks, 'terminal')['rule_key'])

    def test_invalid_post_cannot_clear_taint_or_consume_the_matching_record(self):
        good = BOARD_FIXTURES[0]
        hooks = self.host(**good['settings'])
        authors = good['kanban_result']
        args = {'task_id': 'fixture'}
        self.pre(hooks, 'kanban_show', args, call_id='board')
        post = hooks['post_tool_call']
        post('kanban_show', {'task_id': 'other'}, session_id='fixture', tool_call_id='board', status='ran', result=authors)
        self.assertIsNotNone(self.pre(hooks, 'terminal'))
        post('kanban_show', args, session_id='fixture', tool_call_id='board', result=authors)
        self.assertIsNotNone(self.pre(hooks, 'terminal'))
        post('kanban_show', args, session_id='fixture', tool_call_id='board', status='ran', result=authors)
        self.assertIsNone(self.pre(hooks, 'terminal'))

    def test_delayed_turn_and_missing_session_do_not_reset_state(self):
        hooks = self.host()
        self.turn(hooks, 'first')
        self.turn(hooks, 'second')
        self.pre(hooks, 'web_search')
        self.turn(hooks, 'first')
        self.assertIsNotNone(self.pre(hooks, 'terminal'))
        anonymous = {'cwd': str(self.workspace)}
        hooks['pre_llm_call'](turn_id='first', user_message='fixture', **anonymous)
        hooks['pre_tool_call']('web_search', {}, **anonymous)
        hooks['pre_llm_call'](turn_id='other', user_message='fixture', **anonymous)
        self.assertIsNotNone(hooks['pre_tool_call']('terminal', {'command': 'ls'}, **anonymous))

    def test_numeric_turn_order_rejects_an_unseen_older_turn(self):
        hooks = self.host()
        self.turn(hooks, '2')
        self.pre(hooks, 'web_search')
        self.turn(hooks, '1')
        self.assertIsNotNone(self.pre(hooks, 'terminal'))

    def test_reused_tool_id_never_clears_provisional_taint(self):
        good = BOARD_FIXTURES[0]
        hooks = self.host(**good['settings'])
        args = {'task_id': 'fixture'}
        self.turn(hooks, '1')
        for turn in ('1', '2', '3'):
            self.turn(hooks, turn)
            self.pre(hooks, 'kanban_show', args, call_id='reused')
        hooks['post_tool_call']('kanban_show', args, session_id='fixture', tool_call_id='reused', status='ran',
                                result=good['kanban_result'])
        self.assertIsNotNone(self.pre(hooks, 'terminal'))

    def test_outcomes_hash_only_and_host_learning(self):
        hooks = self.host()
        source_args = {'urls': ['https://example.com/path?note=SOURCE_FIXTURE_MARKER']}
        self.pre(hooks, 'read_fixture', source_args, call_id='source')
        hooks['post_tool_call']('read_fixture', source_args, result='RESULT_FIXTURE_MARKER', status='ran',
                                session_id='fixture', tool_call_id='source')
        self.assertIsNone(self.pre(hooks, 'web_extract', {'urls': ['https://example.com/another']}))
        args = {'url': 'https://example.net/path?note=ARGS_FIXTURE_MARKER'}
        self.assertIn('TAINTED_NEW_HOST', self.pre(hooks, 'web_extract', args, call_id='denied')['rule_key'])
        hooks['post_tool_call']('web_extract', args, result='RESULT_FIXTURE_MARKER', status='denied',
                                session_id='fixture', tool_call_id='denied')
        self.assertIsNotNone(self.pre(hooks, 'web_extract', args, call_id='ran'))
        hooks['post_tool_call']('web_extract', args, result='RESULT_FIXTURE_MARKER', status='ran',
                                session_id='fixture', tool_call_id='ran')
        self.assertIsNotNone(self.pre(hooks, 'web_extract', args, call_id='asked-again'))
        raw = (self.pins / 'taint.log').read_text()
        self.assertNotIn('FIXTURE_MARKER', raw)
        self.assertEqual((self.pins / 'taint.log').stat().st_mode & 0o777, 0o600)
        rows = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual([r['outcome'] for r in rows], ['asked', 'refused', 'asked', 'ran', 'asked'])
        self.assertEqual([r['tool_call_id'] for r in rows], ['denied', 'denied', 'ran', 'ran', 'asked-again'])
        self.assertEqual(rows[0]['new_hosts'], ['example.net'])
        self.assertEqual(rows[0]['sources_total'], 1)
        self.assertRegex(rows[0]['sources'][0]['args_sha256'], r'^sha256:[a-f0-9]{64}$')
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(['--pin-dir', str(self.pins), 'taint-log', '--last', '1']), 0)
        self.assertEqual(json.loads(out.getvalue())['outcome'], 'asked')

    def test_source_completion_does_not_learn_its_host(self):
        hooks = self.host()
        first = {'url': 'https://example.net/fixture/first'}
        self.assertIsNone(self.pre(hooks, 'web_extract', first, call_id='first'))
        hooks['post_tool_call']('web_extract', first, session_id='fixture', tool_call_id='first', status='ran')
        result = self.pre(hooks, 'web_extract', {'url': 'https://example.net/fixture/second'})
        self.assertIn('TAINTED_NEW_HOST:example.net', (result or {}).get('rule_key', ''))

    def test_bad_config_warns_once_and_falls_back(self):
        with self.assertLogs(level='WARNING') as records:
            hooks = self.host(preset='quiet', allowed_hosts='invalid')
        self.assertEqual(len(records.output), 1)
        self.turn(hooks, '1')
        self.pre(hooks, 'web_search')
        self.turn(hooks, '2')
        self.assertIn('TAINTED_SHELL', self.pre(hooks, 'terminal')['rule_key'])

    def test_pre_tool_call_holds_when_session_lookup_raises(self):
        row = next(row for row in VECTORS if row['name'] == 'hook-boundary-error')
        hooks = TaintHooks(Settings(), self.pins, provenance=lambda tool: None)
        with self.assertLogs(level='WARNING'), patch.object(hooks, '_session', side_effect=RuntimeError('Fixture')):
            result = self.pre({'pre_tool_call': hooks.pre_tool_call}, row['hermes']['tool'], row['hermes']['args'])
        self.assertEqual(result['action'], row['hook_error_action'])
        self.assertIn('TAINT_ENGINE_ERROR', result['rule_key'])

    def test_log_parallel_and_no_follow(self):
        ctx = multiprocessing.get_context('spawn')
        workers = [ctx.Process(target=append_fixture, args=(self.pins, n)) for n in range(2)]
        for proc in workers:
            proc.start()
        for proc in workers:
            proc.join(10)
            if proc.is_alive():
                proc.terminate()
                proc.join()
            self.assertEqual(proc.exitcode, 0)
        log = TaintLog(self.pins)
        rows = [json.loads(row) for row in log.lines()]
        self.assertEqual(len(rows), 40)
        self.assertEqual({(row['worker'], row['index']) for row in rows}, {(w, i) for w in range(2) for i in range(20)})
        self.assertEqual(log.lines(0), [])
        log.path.unlink()
        target = self.base / 'fixture'
        target.write_text('fixture')
        log.path.symlink_to(target)
        with self.assertRaises(OSError):
            log.append({})
        with self.assertRaises(OSError):
            log.lines()
        self.assertEqual(target.read_text(), 'fixture')
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(['--pin-dir', str(self.pins), 'taint-log']), 1)
