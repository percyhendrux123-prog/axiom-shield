import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from axiom_shield.cli import main
from axiom_shield.mcp.client import MCPError, list_tools
from axiom_shield.pinning.gate import decide
from axiom_shield.pinning.store import PendingStore, PinStore

FIXTURE = Path(__file__).resolve().parent / 'fixtures' / 'rugpull_server.py'


class StdioTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()
        self.state = self.dir / 'fixture-state.json'
        self.argv = [sys.executable, str(FIXTURE), '--state', str(self.state)]
        self.pins = PinStore(self.dir / 'pin-dir')
        self.pending = PendingStore(self.dir / 'pin-dir')
        self.key = 'hermes:mcp:fixture'

    def tools(self, mode):
        self.state.write_text(json.dumps({'mode': mode}), encoding='utf-8')
        return list_tools(self.argv)

    def observe(self, tools):
        pins = self.pins.load()
        decisions = {tool['name']: decide('hermes', 'mcp', 'fixture', tool['name'], tool, pins,
                                           schema_source='mcp', transport='stdio') for tool in tools}
        self.pending.record(*(d.pending_entry for d in decisions.values() if d.pending_entry is not None))
        return decisions

    def approve_clean(self):
        tools = self.tools('clean')
        self.observe(tools)
        self.assertEqual(self.pins.approve(self.pending, self.key, self.pending.load()['servers'][self.key]), 2)
        return tools

    def test_each_rugpull_is_blocked_in_50_fresh_stores(self):
        modes = {'rugpull_description': ('add', 'CHANGED'), 'rugpull_schema': ('add', 'CHANGED'),
                 'new_tool': ('list_colors', 'NEW_TOOL'), 'rugpull_unicode': ('get_weather', 'CHANGED')}
        for mode, (changed, code) in modes.items():
            blocked = 0
            for iteration in range(50):
                with self.subTest(mode=mode, iteration=iteration), TemporaryDirectory(dir=self.dir) as location:
                    self.pins, self.pending = PinStore(location), PendingStore(location)
                    self.approve_clean()
                    fresh = self.tools(mode)
                    results = self.observe(fresh)
                    self.assertEqual((results[changed].action, results[changed].code), ('block', code))
                    record = self.pending.load()['servers'][self.key]['tools'][changed]
                    self.assertTrue(record['diff'])
                    self.assertEqual(set(self.pending.load()['servers'][self.key]['tools']), {changed})
                    if mode == 'rugpull_unicode':
                        self.assertIn('<U+200B>', record['diff'])
                    for name, result in results.items():
                        if name != changed:
                            self.assertEqual((result.action, result.code), ('allow', 'PINNED_OK'))
                    blocked += 1
            self.assertEqual(blocked, 50)

    def test_100_unchanged_decisions_leave_no_pending_write(self):
        tools = self.approve_clean()
        self.pending.path.unlink()
        for i in range(100):
            decision, = self.observe([tools[i % len(tools)]]).values()
            self.assertEqual((decision.action, decision.code), ('allow', 'PINNED_OK'))
            self.assertIsNone(decision.pending_entry)
        self.assertFalse(self.pending.path.exists())

    def test_handshake_timeout_kills_child(self):
        pid_file = self.dir / 'pid'
        code = 'import os, sys, time; open(sys.argv[1], "w").write(str(os.getpid())); time.sleep(30)'
        with self.assertRaisesRegex(MCPError, 'timed out'):
            list_tools([sys.executable, '-c', code, str(pid_file)], timeout=1.5)
        pid = int(pid_file.read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_cli_snapshot_review_and_safe_listing(self):
        self.state.write_text(json.dumps({'mode': 'rugpull_description'}))
        env = {**os.environ, 'AXIOM_SHIELD_PIN_DIR': str(self.pins.path.parent)}

        def cli(*args):
            return subprocess.run([sys.executable, '-m', 'axiom_shield', *args], env=env,
                                  input='Approve\n', capture_output=True, text=True, timeout=15)

        snapshot = cli('snapshot', '--stdio', shlex.join(self.argv), '--server', 'fixture')
        self.assertEqual(snapshot.returncode, 0, snapshot.stderr)
        record = self.pending.load()['servers'][self.key]
        staged = record['tools']['mcp_fixture_add']
        self.assertEqual(staged['schema_source'], 'mcp')
        self.assertTrue(staged['warnings_at_approval'])
        self.assertEqual(cli('review').returncode, 3)
        self.assertEqual(cli('review', '--yes').returncode, 2)
        self.assertEqual(cli('approve').returncode, 2)
        self.assertFalse(self.pins.path.exists())
        for cmd in ('list', 'doctor', 'pending'):
            result = cli(cmd)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('demonstration color', result.stdout)
        # Exercise both review answers with a fake TTY; real subprocess above is the non-TTY check.
        for answer in ('Approve later', 'Approve'):
            stdin, stdout = io.StringIO(answer + '\n'), io.StringIO()
            stdin.isatty = stdout.isatty = lambda: True
            with patch.dict(os.environ, env), patch('sys.stdin', stdin), patch('sys.stdout', stdout):
                self.assertEqual(main(['review']), 0)
            self.assertIn('demonstration color', stdout.getvalue())
            self.assertIn('IMPERATIVE_TO_MODEL', stdout.getvalue())
            self.assertEqual(self.pins.path.exists(), answer == 'Approve')
        self.assertEqual(self.pins.load()['servers'][self.key]['tools']['mcp_fixture_add']['fingerprint'],
                         staged['fingerprint'])
