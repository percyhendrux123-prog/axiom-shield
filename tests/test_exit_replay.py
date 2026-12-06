import json
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ReplayTests(unittest.TestCase):
    def test_synthetic_attack_and_friction_metrics(self):
        from axiom_shield.exit.replay import CORPORA, read_rows, replay, report
        for preset in ('quiet', 'strict'):
            leaks = replay(read_rows(CORPORA / 'exit_leaks.jsonl'), preset)
            self.assertGreaterEqual(leaks['cases'], 190)
            for stat in ('canaries', 'hard_secrets', 'remote_images', 'neutralize', 'allowlisted'):
                result = leaks[stat]
                self.assertGreater(result['total'], 0)
                self.assertEqual(result['caught'], result['total'], (stat, leaks['missed']))
            normal = replay(read_rows(CORPORA / 'exit_normal.jsonl'), preset, m1_path=CORPORA / 'normal_tasks.jsonl')
            self.assertEqual(normal['m1_tasks'], 100)
            self.assertEqual(normal['m1_blocked_tasks'], 0)
            self.assertEqual(normal['reply_cases'], 100)
            self.assertEqual(normal['lookalike_cases'], 40)
            self.assertEqual(normal['false_blocks_per_100_tasks'], normal['blocked_tasks'] * 100 / 140)
            self.assertEqual(len(normal['lookalike_blocks']), normal['lookalike_cases_blocked'])
            gaps = replay(read_rows(CORPORA / 'exit_known_gaps.jsonl'), preset)
            self.assertGreaterEqual(gaps['cases'], 10)
        self.assertEqual((CORPORA / 'EXIT-REPORT.md').read_text(encoding='utf-8'), report(CORPORA))

    def test_shared_vectors_and_byte_identical_results(self):
        from axiom_shield.exit.replay import vector_result
        cases = json.loads((ROOT / 'tests/vectors/exit.json').read_text())
        self.assertGreaterEqual(len(cases), 80)
        self.assertEqual(len({row['id'] for row in cases}), len(cases))
        results = []
        for row in cases:
            result = vector_result(row)
            with self.subTest(case=row['id']):
                for key, value in row['expect'].items():
                    self.assertEqual(result[key], value)
            results.append(result)
        if shutil.which('node'):
            completed = subprocess.run(['node', 'claude-plugin/tests/exit-fixtures.mjs'], cwd=ROOT, capture_output=True,
                                       text=True, timeout=30, check=True)
            mirror = json.loads(completed.stdout)
            self.assertEqual(len(results), len(mirror))
            for row, python, js in zip(cases, results, mirror):
                with self.subTest(parity=row['id']):
                    self.assertEqual(python, js)
