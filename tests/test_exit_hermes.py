from contextlib import redirect_stderr, redirect_stdout
from concurrent.futures import ThreadPoolExecutor
import io
import json
import sys
import unittest
from unittest.mock import patch

import test_taint_hermes as m1
from test_exit_scan import MARKER


class ExitHookTests(unittest.TestCase):
    setUp = m1.TaintHookTests.setUp
    pre = m1.TaintHookTests.pre

    def host(self, **config):
        # Borrow the M1 harness without registering a pre-M2 host API.
        self.hold = {}
        hold = self.hold

        class Host(m1.FakeHost):
            def register_hook(self, key, hook, *, hold_stream=False):
                super().register_hook(key, hook)
                hold[key] = hold_stream

        with patch.object(m1, 'FakeHost', Host):
            return m1.TaintHookTests.host(self, **config)

    def seed(self, path=None):
        from axiom_shield.exit.canary import CanaryStore
        store = CanaryStore(path or self.pins)
        store.init()
        store.add_literal('fixture', MARKER)
        return store

    def test_exit_hooks_end_to_end(self):
        self.seed()
        hooks = self.host()
        self.assertTrue(self.hold['transform_llm_output'])
        self.assertFalse(self.hold['pre_tool_call'])
        self.pre(hooks, 'web_search', {'query': 'untrusted synthetic example'})
        self.assertEqual(self.pre(hooks, 'terminal', {'command': MARKER})['action'], 'block')
        self.assertIsNone(self.pre(hooks, 'write_file', {'path': 'fixture.txt', 'content': MARKER}))
        self.assertEqual(self.pre(hooks, 'terminal', {'command': 'ls'})['action'], 'approve')
        render = hooks['transform_llm_output']
        self.assertIsNone(render('ordinary text', 'fixture', 'synthetic', 'demo'))
        self.assertNotIn(MARKER, render(MARKER, 'fixture', 'synthetic', 'demo'))
        with self.assertRaises(ValueError):
            render('é' * (2**19 + 1), 'fixture', 'synthetic', 'demo')
        raw = (self.pins / 'exit.log').read_text()
        self.assertNotIn(MARKER, raw + (self.pins / 'taint.log').read_text())
        self.assertEqual([json.loads(line)['outcome'] for line in raw.splitlines()], ['blocked', 'seen', 'rewritten'])
        self.assertEqual((self.pins / 'exit.log').stat().st_mode & 0o777, 0o600)
        self.assertIsNone(self.host(reply_guard='off').get('transform_llm_output'))
        self.host(reply_guard='after')
        self.assertFalse(self.hold['transform_llm_output'])

    def test_pinning_precedes_exit_and_tool_guard_is_independent(self):
        self.seed()
        hooks = self.host()
        self.assertIn('server not yet approved', self.pre(hooks, 'mcp__fixture__read', {'data': MARKER})['message'])
        self.assertFalse((self.pins / 'exit.log').exists())
        hooks = self.host(modules=['exit'])
        self.assertEqual(self.pre(hooks, 'terminal', {'command': MARKER})['action'], 'block')
        self.assertIsNone(self.pre(hooks, 'terminal', {'command': 'ls'}))
        for leaf in ('canary.key', 'canaries.json'):
            for tool in ('read_file', 'search_files', 'terminal'):
                self.assertEqual(self.pre(hooks, tool, {'path': str(self.pins / leaf)})['action'], 'block')
        store = self.seed(self.workspace / 'owner')
        hooks = self.host(modules=['exit'], canary_dir=str(store.path.parent))
        self.assertEqual(self.pre(hooks, 'read_file', {'path': 'owner/canaries.json'})['action'], 'block')
        self.assertEqual(self.pre(hooks, 'terminal', {'command': 'axiom-shield canary new --label sample'})['action'], 'block')
        alias = self.workspace / 'alias.txt'
        alias.symlink_to(store.key_path)
        self.assertEqual(self.pre(hooks, 'read_file', {'path': 'alias.txt'})['action'], 'block')

    def test_owner_cli_and_concurrent_log(self):
        from axiom_shield.cli import main
        from axiom_shield.exit.canary import CanaryStore
        from axiom_shield.exit.log import ExitLog
        prefix = ['--pin-dir', str(self.pins)]
        out = io.StringIO()
        with redirect_stdout(out), patch('sys.stdin', io.StringIO(MARKER + '\n')):
            self.assertEqual(main(prefix + ['canary', 'init']), 0)
            self.assertEqual(main(prefix + ['canary', 'new', '--label', 'fixture']), 0)
            self.assertEqual(main(prefix + ['canary', 'add-literal', '--label', 'other']), 0)
        emitted = out.getvalue().splitlines()
        self.assertEqual(sum(line.startswith('rpk_live_') for line in emitted), 1)
        self.assertEqual(sum('archive lists' in line for line in emitted), 1)
        self.assertNotIn(MARKER, out.getvalue())
        self.assertEqual(CanaryStore(self.pins).load().literals, (('other', MARKER),))
        with redirect_stderr(io.StringIO()), patch('sys.stdin', io.StringIO('short')):
            self.assertEqual(main(prefix + ['canary', 'add-literal', '--label', 'other']), 1)
        log = ExitLog(self.pins)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda n: log.append({'fixture': n}), range(40)))
        self.assertEqual({json.loads(line)['fixture'] for line in log.lines()}, set(range(40)))
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(prefix + ['exit-log', '--last', '2']), 0)
        self.assertEqual(len(out.getvalue().splitlines()), 2)

    def test_alert_is_sanitized_and_does_not_wait_for_command(self):
        from axiom_shield.exit.log import ExitLog
        self.seed()
        output = self.workspace / 'alert.json'
        hooks = self.host(modules=['exit'], alert_command=[sys.executable, '-c',
                         'import sys; from pathlib import Path; Path(sys.argv[1]).write_text(sys.stdin.read())', str(output)])
        log_class = f'{self.module.__name__}.axiom_shield.exit.log'
        alert = __import__(log_class, fromlist=['ALERT_THREADS'])
        self.assertEqual(self.pre(hooks, 'terminal', {'command': MARKER})['action'], 'block')
        with alert.ALERT_LOCK:
            pending = list(alert.ALERT_THREADS)
        for thread in pending:
            thread.join(6)
        self.assertEqual(json.loads(output.read_text())['code'], 'EXIT_CANARY')
        self.assertNotIn(MARKER, output.read_text())
        self.assertTrue(ExitLog(self.pins).lines())

    def test_invalid_shared_config_preserves_canary_location(self):
        source = self.seed(self.workspace / 'owner')
        with self.assertLogs(level='WARNING') as warnings:
            hooks = self.host(taint_scope='bad', canary_dir=str(source.path.parent))
        self.assertEqual(len(warnings.output), 1)
        self.assertEqual(self.pre(hooks, 'terminal', {'command': MARKER})['action'], 'block')

    def test_local_canary_hostname_is_never_written_to_taint_log(self):
        self.seed()
        hooks = self.host()
        self.pre(hooks, 'web_search')
        host = MARKER.lower() + '.example.net'
        args = {'path': 'fixture.txt', 'content': 'https://' + host + '/fixture'}
        self.assertEqual(self.pre(hooks, 'write_file', args)['action'], 'approve')
        self.assertNotIn(host, (self.pins / 'taint.log').read_text())
        self.assertNotIn(host, (self.pins / 'exit.log').read_text())

    def test_tool_guard_that_breaks_blocks_the_call(self):
        self.seed()
        hooks = self.host()
        module = __import__('sys').modules[hooks['transform_llm_output'].__self__.__class__.__module__]
        with patch.object(module.ExitLog, 'record', side_effect=OSError(28, 'full')):
            self.assertEqual(self.pre(hooks, 'terminal', {'command': MARKER})['action'], 'block')
        with patch.object(module, 'decide_exit', side_effect=RuntimeError('fixture')):
            self.assertEqual(self.pre(hooks, 'terminal', {'command': 'ls'})['action'], 'block')

    def test_unheld_reply_guard_never_lets_the_original_through(self):
        """Without hold_stream Hermes sends the original when this hook raises or times out, so it must do neither."""
        import threading
        import time
        self.seed()
        render = self.host(reply_guard='after')['transform_llm_output']
        self.assertIsNone(render('ordinary text'))
        self.assertNotIn(MARKER, render(MARKER))
        too_long = MARKER + 'é' * (2**19 + 1)
        module = __import__('sys').modules[render.__self__.__class__.__module__]
        full_disk = patch.object(module.ExitLog, 'record', side_effect=OSError(28, 'full'))
        for name, text, broken in (('too long', too_long, None), ('full disk', MARKER, full_disk)):
            with self.subTest(name):
                if broken:
                    with broken:
                        out = render(text)
                else:
                    out = render(text)
                self.assertIsInstance(out, str)
                self.assertTrue(out)
                self.assertNotIn(MARKER, out)
        with patch.object(threading.Thread, 'start', side_effect=RuntimeError("can't start new thread")):
            self.assertEqual(render('ordinary text'), module.WITHHELD)
            self.assertEqual(render(MARKER), module.WITHHELD)
        release = threading.Event()
        self.addCleanup(release.set)
        with patch.object(module, 'guard_reply', side_effect=lambda *a: release.wait(5)), \
                patch.object(module, 'UNHELD_LIMIT', 0.05):
            started = time.monotonic()
            self.assertNotIn(MARKER, render(MARKER))
            self.assertLess(time.monotonic() - started, 2)

    def test_legacy_host_registers_after_delivery_transform(self):
        self.seed()

        class LegacyHost(m1.FakeHost):
            def register_hook(self, key, hook):
                super().register_hook(key, hook)

        with patch.object(m1, 'FakeHost', LegacyHost), self.assertLogs(level='WARNING') as warnings:
            hooks = m1.TaintHookTests.host(self, modules=['exit'])
        self.assertIn('does not expose hold_stream', '\n'.join(warnings.output))
        render = hooks['transform_llm_output']
        self.assertIsNone(render('ordinary text'))
        self.assertNotIn(MARKER, render(MARKER))
