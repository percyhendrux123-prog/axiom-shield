from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from axiom_shield.hermes.adapter import RegistryAdapter
from axiom_shield.hermes.hook import ShieldHooks
from axiom_shield.pinning.store import PendingStore, PinStore


class HookTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name).resolve() / 'test-pins'
        no_pin_override = patch.dict('os.environ', {'AXIOM_SHIELD_PIN_DIR': ''})
        no_pin_override.start()
        self.addCleanup(no_pin_override.stop)
        self.name = 'mcp_rugpull_add'
        self.schemas = {self.name: {'description': 'Add numbers.', 'parameters': {'type': 'object'}},
                        'another': {'description': 'List items.'}, 'ext': {'description': 'List pages.'},
                        'addon': {'description': 'List sample entries.'}}
        self.groups = {self.name: 'mcp-rugpull', 'terminal': 'terminal', 'read_file': 'files',
                       'another': 'mcp-other', 'ext': 'demo_extension', 'addon': 'terminal'}
        adapter = RegistryAdapter(toolset=self.groups.get, schema=self.schemas.get, names=lambda: list(self.groups),
                                  core_toolsets={'terminal', 'files'},
                                  builtin=lambda name: name in {'terminal', 'read_file'})
        self.hook = ShieldHooks({'pin_dir': str(self.dir)}, adapter=adapter)
        self.pins, self.pending = PinStore(self.dir), PendingStore(self.dir)

    def call(self, name, args=None):
        return self.hook.pre_tool_call(tool_name=name, args=args or {}, task_id='fixture')

    def approve_demo(self):
        self.call(self.name)
        key = 'hermes:mcp:rugpull'
        self.assertEqual(self.pins.approve(self.pending, key, self.pending.load()['servers'][key]), 1)

    def test_hook_unpinned_unchanged_changed(self):
        blocked = self.call(self.name)
        self.assertEqual(blocked['action'], 'block')
        self.assertIn('server not yet approved', blocked['message'])
        self.approve_demo()
        self.assertIsNone(self.call(self.name))
        self.schemas[self.name]['description'] = 'Add two demo integers.'
        blocked = self.call(self.name)
        self.assertEqual(blocked['action'], 'block')
        self.assertNotIn('demo integers', blocked['message'])
        self.assertIn('changed since', blocked['message'])
        self.assertIn('demo integers', self.pending.load()['servers']['hermes:mcp:rugpull']['tools'][self.name]['diff'])

    def test_core_guard_and_corrupt_store(self):
        self.assertIsNone(self.call('terminal', {'command': 'pwd'}))
        self.dir.mkdir()
        self.pins.path.write_text('{bad')
        for name in (self.name, 'another', 'ext'):
            message = self.call(name)['message']
            self.assertIn('pins.json', message)
            self.assertIn('axiom-shield doctor', message)
        self.assertIsNone(self.call('terminal', {'command': 'pwd'}))
        self.assertEqual(self.call('terminal', {'command': f'ls {self.dir}'})['action'], 'block')
        self.assertIsNone(self.call('read_file', {'path': str(self.dir / 'pins.json')}))
        for command in ('axiom-shield approve', 'axiom-shield review --approve', 'axiom-shield review',
                        'python3 -m axiom_shield review', 'python3 -m axiom_shield approve'):
            self.assertEqual(self.call('terminal', {'command': command})['action'], 'block')
        self.assertIn('ENGINE_ERROR', self.call('unknown')['message'])

    def test_sweep_records_removal_and_plugin(self):
        self.approve_demo()
        del self.groups[self.name]
        with self.assertLogs('axiom_shield.hermes.hook', level='WARNING') as log:
            self.assertIsNone(self.hook.on_session_start(session_id='fixture'))
        self.assertEqual(len(log.output), 1)
        observed = self.pending.load()['servers']
        removed = observed['hermes:mcp:rugpull']['tools'][self.name]
        self.assertEqual(removed['change'], 'removed')
        self.assertIn('-  "description"', removed['diff'])
        self.assertEqual(observed['hermes:plugin:demo_extension']['tools']['ext']['change'], 'new_server')
        self.assertIn(self.name, self.pins.load()['servers']['hermes:mcp:rugpull']['tools'])

    def test_handles_wrapped_function_schema(self):
        self.schemas[self.name] = {'type': 'function', 'function': self.schemas[self.name]}
        self.approve_demo()
        self.assertIsNone(self.call(self.name))

    def test_plugin_in_core_named_toolset_still_needs_approval(self):
        self.assertIn('server not yet approved', self.call('addon')['message'])
        self.assertIn('addon', self.pending.load()['servers']['hermes:plugin:terminal']['tools'])
        self.assertIsNone(self.call('terminal'))
