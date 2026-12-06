"""Redacted audit records and optional owner-configured asynchronous alerts."""
import logging
from pathlib import Path
import subprocess
from threading import BoundedSemaphore, Lock, Thread

from ..pinning.canonical import canonical
from ..pinning.gate import timestamp
from ..pinning.store import _Store
from ..taint.log import TaintLog, digest
from .secrets import scan

LOG = logging.getLogger(__name__)
ALERT_THREADS = set()
ALERT_LOCK = Lock()
_ALERT_SLOTS = BoundedSemaphore(4)


class ExitLog(TaintLog):
    def __init__(self, pin_dir):
        _Store.__init__(self, Path(pin_dir) / 'exit.log')

    def record(self, row):
        try:
            self.append(row)
        except (OSError, ValueError, TypeError, RecursionError):
            LOG.warning('Axiom Shield could not append an exit audit row.')

    def alert(self, command, row):
        if not command:
            return
        if not _ALERT_SLOTS.acquire(blocking=False):
            LOG.warning('Axiom Shield exit alert capacity exhausted.')
            return

        def run_alert():
            try:
                subprocess.run(command, input=canonical(row) + b'\n', stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=5, check=True, shell=False)
            except (OSError, ValueError, subprocess.SubprocessError):
                self.record({**row, 'at': timestamp(), 'alert_error': True})
            finally:
                with ALERT_LOCK:
                    ALERT_THREADS.discard(worker)
                _ALERT_SLOTS.release()

        worker = Thread(target=run_alert, daemon=True, name='shield-exit-alert')
        with ALERT_LOCK:
            ALERT_THREADS.add(worker)
        try:
            worker.start()
        except RuntimeError:
            with ALERT_LOCK:
                ALERT_THREADS.discard(worker)
            _ALERT_SLOTS.release()
            LOG.warning('Axiom Shield could not start an exit alert.')


def record(store, *, session, surface, code, findings, outcome, tool=None, args=None, hosts=()):
    def safe(value):
        if value is None:
            return None
        try:
            value = str(value)
            return value if len(value) <= 200 and not scan(value, store) else '<redacted>'
        except Exception:
            return '<redacted>'

    evidence = []
    for finding in findings:
        data = finding.metadata()
        if 'label' in data:
            data['label'] = safe(data['label'])
        if data not in evidence:
            evidence.append(data)
    return {'v': 1, 'at': timestamp(), 'host': 'hermes', 'session': safe(session), 'surface': surface,
            'tool': safe(tool), 'args_sha256': digest(args) if args is not None else None, 'code': code,
            'findings': evidence, 'hosts': list(hosts), 'outcome': outcome, 'canary': 'on' if store.key else 'off'}
