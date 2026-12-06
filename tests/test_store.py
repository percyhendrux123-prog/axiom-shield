import multiprocessing
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from axiom_shield.pinning.gate import decide
from axiom_shield.pinning.store import PendingStore, PinStore, StoreError, resolve_pin_dir


def put_entry(root, n):
    pending = PendingStore(root)
    name = f"demo_{n}"
    definition = {"name": name, "description": "Read a demo value.", "input_schema": None}
    result = decide("hermes", "mcp", "fixture", name, definition, PinStore(root).load())
    pending.record(result.pending_entry)


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "pins"
        self.pins, self.pending = PinStore(self.root), PendingStore(self.root)

    def test_modes_and_atomic_replace(self):
        put_entry(self.root, 1)
        key, record = next(iter(self.pending.load()["servers"].items()))
        self.assertEqual(self.pins.approve(self.pending, key, record), 1)
        before = self.pins.path.read_bytes()
        put_entry(self.root, 2)
        key, record = next(iter(self.pending.load()["servers"].items()))
        with patch("axiom_shield.pinning.store.os.replace", side_effect=OSError("simulated crash")):
            with self.assertRaises(OSError):
                self.pins.approve(self.pending, key, record)
        self.assertEqual(self.pins.path.read_bytes(), before)
        self.assertEqual(self.pending.load()["servers"][key], record)
        for path in self.root.rglob("*"):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700 if path.is_dir() else 0o600, path.name)

    def test_two_processes_preserve_both_writers(self):
        ctx = multiprocessing.get_context("spawn")
        writers = [ctx.Process(target=put_entry, args=(self.root, n)) for n in range(16)]
        for p in writers:
            p.start()
        for p in writers:
            p.join(10)
            if p.is_alive():
                p.kill()
                p.join()
            self.assertEqual(p.exitcode, 0)
            p.close()
        self.assertEqual(len(next(iter(self.pending.load()["servers"].values()))["tools"]), 16)

    def test_version_and_json_shape_fail_closed(self):
        self.root.mkdir()
        for malformed in ['{"version":2,"servers":{}}', '{"version":true,"servers":{}}', '{',
                          '{"version":1,"servers":{"a":{}}}',
                          '{"version":1,"servers":{},"servers":{}}']:
            self.pins.path.write_text(malformed)
            with self.assertRaisesRegex(StoreError, "pins.json.*axiom-shield doctor"):
                self.pins.load()

    def test_changed_pending_cannot_be_approved_under_old_review(self):
        put_entry(self.root, 1)
        key, old = next(iter(self.pending.load()["servers"].items()))
        put_entry(self.root, 2)
        self.assertEqual(self.pins.approve(self.pending, key, old), 0)
        self.assertFalse(self.pins.path.exists())

    def test_environment_wins_over_config(self):
        with patch.dict(os.environ, {"AXIOM_SHIELD_PIN_DIR": str(self.root)}):
            self.assertEqual(resolve_pin_dir("elsewhere"), self.root)

    def test_reads_reject_symlink_and_tampered_definition(self):
        put_entry(self.root, 1)
        key, record = next(iter(self.pending.load()["servers"].items()))
        self.pins.approve(self.pending, key, record)
        original = self.pins.path.with_suffix('.original')
        self.pins.path.rename(original)
        self.pins.path.symlink_to(original)
        with self.assertRaises(StoreError):
            self.pins.load()
        self.pins.path.unlink()
        original.rename(self.pins.path)
        doc = self.pins.load()
        doc['servers'][key]['tools']['demo_1']['definition']['description'] = 'A different description.'
        self.pins.path.write_text(json.dumps(doc))
        with self.assertRaises(StoreError):
            self.pins.load()

    def test_audit_write_failure_leaves_pins_inactive(self):
        put_entry(self.root, 1)
        key, record = next(iter(self.pending.load()['servers'].items()))
        (self.root / 'approvals.log').mkdir()
        with self.assertRaises(OSError):
            self.pins.approve(self.pending, key, record)
        self.assertFalse(self.pins.path.exists())
        self.assertEqual(self.pending.load()['servers'][key], record)
