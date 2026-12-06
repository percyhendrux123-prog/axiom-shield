"""Private JSON-lines audit, using the same lock as the Python pin store."""
from collections import deque
import os
from pathlib import Path
import stat

from ..pinning.canonical import canonical, fingerprint
from ..pinning.gate import timestamp
from ..pinning.store import _Store, _sync_dir


class TaintLog(_Store):
    def __init__(self, pin_dir):
        super().__init__(Path(pin_dir) / "taint.log")

    def append(self, record):
        data = canonical(record) + b"\n"
        with self._locked():
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            with os.fdopen(fd, "ab") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise OSError("Unsafe taint log file")
                if stat.S_IMODE(info.st_mode) != 0o600:
                    os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            _sync_dir(self.path.parent)

    def lines(self, last=None):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return []
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("Unsafe taint log file")
            complete = (line for line in stream if line.endswith("\n"))
            return list(complete) if last is None else list(deque(complete, maxlen=last))


def digest(args):
    try:
        return fingerprint(args)
    except (TypeError, ValueError, RecursionError):
        return None


def audit_record(session_id, session, call_id, tool, args_hash, decision, settings):
    return {"v": 1, "at": timestamp(), "host": "hermes", "session": session_id, "turn": session.turn,
            "tool": tool, "tool_call_id": call_id, "args_sha256": args_hash, "categories": list(decision.categories),
            "new_hosts": list(decision.new_hosts), "code": decision.code, "preset": settings.preset,
            "scope": settings.taint_scope, "outcome": "asked", "sources_total": session.sources_total,
            "sources": [{"kind": s.kind, "tool": s.tool, "args_sha256": s.args_sha256, "at": s.at}
                        for s in session.sources]}