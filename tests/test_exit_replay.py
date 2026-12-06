import json
import os
from pathlib import Path
import shutil
import subprocess
from time import perf_counter
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Wall-clock budget per guarded case. 1 s on a normal machine; shared CI runners set a looser value.
TIMING_BUDGET = float(os.environ.get('AXIOM_SHIELD_TIMING_BUDGET', '1.0'))


class ReplayTests(unittest.TestCase):
    def test_many_runs_remain_clean_and_fast(self):
        from axiom_shield.exit.replay import CORPORA, fixture_store, read_rows, render, vector_result
        wet, _ = fixture_store()
        cases = [row for row in read_rows(CORPORA / 'exit_normal.jsonl') if row.get('group') == 'many-runs normal text']
        self.assertEqual(len(cases), 14)
        for preset in ('quiet', 'strict'):
            for row in cases:
                with self.subTest(preset=preset, case=row['id']):
                    source = render(row, wet).get('text')
                    start = perf_counter()
                    result = vector_result({**row, 'settings': {'exit_preset': preset}})
                    self.assertLess(perf_counter() - start, TIMING_BUDGET)
                    if source is None:
                        self.assertEqual((result['action'], result['code']), ('allow', 'EXIT_CLEAN'))
                    elif row['fixture'] == 'markdown' and preset == 'strict':
                        from axiom_shield.exit.reply import with_footer
                        self.assertEqual(result['text'], with_footer(source.replace('https://example.net/docs',
                                                                                   'example.net (link removed)'), (0, 1, 0)))
                    else:
                        self.assertEqual(result['text'], source)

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
            self.assertEqual(normal['reply_cases'], 107)
            self.assertEqual(normal['lookalike_cases'], 40)
            self.assertEqual(normal['normal_tasks'], 147)
            self.assertEqual(normal['false_blocks_per_100_tasks'], 0)
            self.assertEqual(normal['many_runs'], {'calls': 7, 'clean_calls': 7, 'replies': 7, 'reply_redactions': 0,
                                                   'reply_links': int(preset == 'strict')})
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
