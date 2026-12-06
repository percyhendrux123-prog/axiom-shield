import json
from pathlib import Path
import unittest
from unittest.mock import patch

from axiom_shield.taint.gate import Settings, decide_taint
from axiom_shield.taint.hosts import hosts_of
from axiom_shield.taint.sources import SourceContext, is_source, trusted_kanban
from axiom_shield.taint.state import TaintState


class SharedVectors(unittest.TestCase):
    def test_policy_vectors(self):
        path = Path(__file__).parent / 'vectors' / 'taint.json'
        rows = json.loads(path.read_text(encoding='utf-8'))
        self.assertGreaterEqual(len(rows), 60)
        self.assertEqual(len({row['name'] for row in rows}), len(rows))
        for row in rows:
            with self.subTest(row=row['name']), patch.dict('os.environ', {'HOME': '/fixture'}):
                settings = Settings.load(row.get('settings', {}))
                state = TaintState().session('fixture', row.get('cwd', '/fixture/work'))
                state.seen_hosts.update(row.get('seen_hosts', []))
                ctx = SourceContext(settings, state.cwd)
                if row.get('tainted', True):
                    state.note(is_source('web_search', {}, ctx))
                call = row['hermes']
                tool, args = call['tool'], call['args']
                if 'kanban_result' in row:
                    self.assertEqual(trusted_kanban(row['kanban_result'], settings.trusted_agents), row['trusted_kanban'])
                source = is_source(tool, args, ctx)
                verdict = decide_taint(tool, args, state, settings)
                self.assertEqual(dict(source=source.kind if source else None, categories=list(verdict.categories),
                                      hosts=sorted(hosts_of(tool, args)), new_hosts=list(verdict.new_hosts),
                                      action=verdict.action, code=verdict.code), row['expect'])