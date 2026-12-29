"""Hermes adapters for the M2 tool and final reply boundaries."""
import json
import logging
from pathlib import Path
import re
import threading

from ..exit.canary import CanarySet, CanaryStore
from ..exit.gate import ENGINE_ERROR, decide_exit
from ..exit.log import ExitLog, record
from ..exit.reply import guard_reply
from ..exit.secrets import scan

PROTECTED = 'Axiom Shield blocked access to its canary store or owner command.'
WITHHELD = 'Axiom Shield withheld this reply because it could not check it (EXIT_ENGINE_ERROR).'
UNHELD_LIMIT = 20.0  # seconds; must stay under Hermes's plugins.hook_callback_timeout (30 by default)
LOG = logging.getLogger(__name__)
_OWNER = re.compile(r'(?:\baxiom-shield\b|\bpython(?:3(?:\.\d+)?)?\s+-m\s+axiom_shield\b)[^\n]{0,240}\bcanary\b')
_LEAVES = re.compile(r'(?<![\w.-])(?:canary\.key|canaries\.json)(?![\w.-])')


def protection(tool, args, directory, cwd):
    text = json.dumps(args, ensure_ascii=False)
    if _LEAVES.search(text) or (tool in {'terminal', 'execute_code'} and _OWNER.search(text)):
        return True
    if tool in {'read_file', 'search_files', 'write_file', 'patch', 'apply_patch'}:
        raw = args.get('path', args.get('file_path'))
        if raw or tool == 'search_files':
            path = (Path(cwd) / Path(raw or '.').expanduser()).resolve()
            return path in (directory / 'canaries.json', directory / 'canary.key') or (
                tool == 'search_files' and directory.is_relative_to(path))
    return False


class ExitHooks:
    def __init__(self, settings, pin_dir, is_native):
        self.settings = settings
        self.pin_dir = pin_dir
        self.is_native = is_native

    def _state(self):
        directory = self.pin_dir()
        return ExitLog(directory), CanaryStore(Path(self.settings.canary_dir).expanduser().resolve()
                                               if self.settings.canary_dir else directory)

    def pre_tool_call(self, tool_name, args, **kw):
        try:
            return self._pre(tool_name, args, kw)
        except Exception:
            return {'action': 'block', 'message': ENGINE_ERROR}

    def _pre(self, tool, args, kw):
        log, source = self._state()
        cwd = kw.get('cwd') or Path.cwd()
        if protection(tool, args, source.path.parent, cwd):
            return {'action': 'block', 'message': PROTECTED}
        error = False
        try:
            store = source.load()
        except (OSError, ValueError, TypeError, RecursionError):
            error, store = True, CanarySet()
        decision = decide_exit(tool, args, self.settings, store, cwd=cwd, native=self.is_native(tool), store_error=error)
        if decision.code != 'EXIT_CLEAN':
            row = record(store, session=kw.get('session_id') or kw.get('task_id'), surface='tool', code=decision.code,
                         findings=decision.findings, outcome={'block': 'blocked', 'approve': 'asked', 'allow': 'seen'}[decision.action],
                         tool=tool, args=None if decision.code == 'EXIT_ENGINE_ERROR' else args, hosts=decision.hosts)
            log.record(row)
            if decision.action == 'block':
                log.alert(self.settings.alert_command, row)
        if decision.action == 'allow':
            return None
        directive = {'action': decision.action, 'message': decision.message}
        if decision.action == 'approve':
            rule = 'possible' if decision.code == 'EXIT_SECRET_SOFT' else decision.code.removeprefix('EXIT_SECRET_').lower()
            directive['rule_key'] = f'axiom-shield:exit:soft:{rule}'
        return directive

    def scrub_taint_row(self, row):
        if not row.get('new_hosts'):
            return row
        try:
            _, source = self._state()
            store = source.load()
            hosts = [host if not scan(host, store) else '<redacted>' for host in row['new_hosts']]
        except Exception:
            hosts = ['<redacted>']
        return {**row, 'new_hosts': hosts}

    def transform_llm_output(self, response_text, session_id=None, model=None, platform=None, **kw):
        try:
            log, source = self._state()
            store = source.load()
            result = guard_reply(response_text, self.settings, store)
            if result.changed:
                log.record(record(store, session=session_id, surface='reply', code='EXIT_REPLY_REWRITTEN',
                                  findings=result.findings, outcome='rewritten'))
                return result.text
        except Exception:
            # Contain original reply, args and store content even in host error reports.
            raise ValueError('Axiom Shield could not inspect this reply (EXIT_ENGINE_ERROR).') from None
        return None

    def transform_unheld_output(self, response_text, session_id=None, model=None, platform=None, **kw):
        """For a host that isn't holding the reply. It sends the original if this hook raises or runs past
        the host's time limit, so failures and slow checks come back as a notice instead."""
        box = {}

        def work():
            try:
                box['out'] = self.transform_llm_output(response_text, session_id, model, platform, **kw)
            except BaseException:
                box['out'] = WITHHELD

        try:
            worker = threading.Thread(target=work, daemon=True, name='axiom-shield-reply')
            worker.start()
            worker.join(UNHELD_LIMIT)
        except Exception:  # no thread to be had: nothing was checked
            return WITHHELD
        return box['out'] if 'out' in box else WITHHELD
