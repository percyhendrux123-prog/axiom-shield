"""Versioned stores. Only explicit owner review calls PinStore.approve."""
from contextlib import contextmanager
import fcntl
import json
import logging
import os
from pathlib import Path
import stat
import tempfile

from .canonical import canonical, fingerprint, server_fingerprint
from .diff import definition_diff
from .gate import timestamp, validate_definition
from .scan import definition_warnings

_PIN_FIELDS = ("fingerprint", "definition", "schema_source", "warnings_at_approval")
_ANY_BASELINE = object()
LOG = logging.getLogger(__name__)


class StoreError(ValueError):
    pass


def resolve_pin_dir(configured=""):
    return Path(os.environ.get("AXIOM_SHIELD_PIN_DIR") or configured or "~/.config/axiom-shield").expanduser().resolve()


def server_key(record):
    return f"{record['host']}:{record['kind']}:{record['server']}"


def empty():
    return {"version": 1, "servers": {}}


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _validate(doc, pending):
    if type(doc["version"]) is not int or doc["version"] != 1 or not isinstance(doc["servers"], dict):
        raise ValueError("invalid store version or structure")
    for key, record in doc["servers"].items():
        if (key != server_key(record) or record["host"] not in {"hermes", "claude-code"}
                or record["kind"] not in {"mcp", "plugin"} or not isinstance(record["server"], str)
                or not record["server"] or not isinstance(record["tools"], dict)
                or any(record[field] is not None and not isinstance(record[field], str)
                       for field in ("transport", "origin", "approved_at"))):
            raise ValueError("invalid server record")
        for name, tool in record["tools"].items():
            validate_definition(name, tool["definition"])
            if (tool["schema_source"] not in {"registry", "mcp", "unavailable"}
                    or tool["fingerprint"] != fingerprint(tool["definition"])
                    or not isinstance(tool["warnings_at_approval"], list)):
                raise ValueError("invalid tool record")
            if pending and (tool["change"] not in {"new_server", "new_tool", "changed", "removed"}
                            or not isinstance(tool["diff"], str) or not isinstance(tool["observed_at"], str)):
                raise ValueError("invalid pending record")
        if server_fingerprint(record["tools"]) != record["server_fingerprint"]:
            raise ValueError("invalid server fingerprint")
    canonical(doc)  # reject invalid Unicode and non-JSON values instead of repairing them


def _private_dir(path):
    if not path.is_dir():
        _private_dir(path.parent)
        path.mkdir(mode=0o700, exist_ok=True)


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class _Store:
    def __init__(self, path):
        self.path = path

    def load(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                raise ValueError("store is not a regular file")
            with os.fdopen(fd, encoding="utf-8") as stream:
                data = json.load(stream, object_pairs_hook=_unique_object)
            _validate(data, isinstance(self, PendingStore))
            return data
        except FileNotFoundError:
            if self.path.is_symlink():
                raise self._error() from None
            return empty()
        except (OSError, TypeError, ValueError, KeyError, AttributeError, RecursionError):
            raise self._error() from None

    def _error(self):
        return StoreError(f"Axiom Shield could not read {self.path}. Ask the owner to run axiom-shield doctor.")

    @contextmanager
    def _locked(self):
        _private_dir(self.path.parent)
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(self.path.parent / ".lock", flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("lock is not a regular file")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _write(self, doc):
        data = canonical(doc) + b"\n"
        fd, tmp = tempfile.mkstemp(prefix=".shield-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self.path)
            _sync_dir(self.path.parent)
        finally:
            Path(tmp).unlink(missing_ok=True)


class PendingStore(_Store):
    def __init__(self, pin_dir):
        super().__init__(Path(pin_dir) / "pending" / "pending.json")

    def record(self, *records):
        if not records:
            return
        with self._locked():
            pending = self.load()
            dirty = False
            for record in records:
                key = server_key(record)
                prior = pending["servers"].get(key, {})
                tools = dict(prior.get("tools", {}))
                for name, tool in record["tools"].items():
                    previous = tools.get(name)
                    if previous is None or previous != {**tool, "observed_at": previous["observed_at"]}:
                        tools[name] = tool
                updated = {**record, "tools": tools, "server_fingerprint": server_fingerprint(tools)}
                if prior != updated:
                    dirty = True
                    pending["servers"][key] = updated
            if dirty:
                self._write(pending)


def review_record(record, approved):
    """Rebuild owner evidence; the pending file is writable by the agent's uid."""
    tools = {}
    for name, observed in record["tools"].items():
        pinned = (approved or {}).get("tools", {}).get(name)
        old = None if pinned is None else pinned["definition"]
        removing = observed["change"] == "removed"
        if removing and old is None:
            continue
        definition = old if removing else observed["definition"]
        digest = fingerprint(definition)
        diff = definition_diff(old, None if removing else definition)
        if not diff and not removing:
            continue
        tools[name] = {**observed, "definition": definition, "fingerprint": digest,
                       "diff": diff, "warnings_at_approval": definition_warnings(definition)}
    return {**record, "tools": tools, "server_fingerprint": server_fingerprint(tools)}


class PinStore(_Store):
    def __init__(self, pin_dir):
        super().__init__(Path(pin_dir) / "pins.json")

    def approve(self, pending, key, reviewed, *, baseline=_ANY_BASELINE):
        """Commit the exact pending snapshot; callers own the human confirmation."""
        with self._locked(), pending._locked():
            pins, observations = self.load(), pending.load()
            current = pins["servers"].get(key)
            if observations["servers"].get(key) != reviewed or (baseline is not _ANY_BASELINE and current != baseline):
                return 0
            changes = review_record(reviewed, current)["tools"]
            if not changes:
                return 0
            tools = dict((current or {}).get("tools", {}))
            for name, observed in changes.items():
                if observed["change"] == "removed":
                    tools.pop(name, None)
                else:
                    tools[name] = {field: observed[field] for field in _PIN_FIELDS}
            now = timestamp()
            pins["servers"][key] = {**reviewed, "tools": tools, "approved_at": now,
                                     "server_fingerprint": server_fingerprint(tools)}
            # Journal the owner's consent before activating the pins. The log
            # records consent, not proof that the subsequent replacement landed.
            event = {"event": "approval_authorized", "approved_at": now, "server": key, "changes": {
                name: {"change": tool["change"], "fingerprint": tool["fingerprint"]}
                for name, tool in changes.items()}}
            fd = os.open(self.path.parent / "approvals.log",
                         os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            with os.fdopen(fd, "ab") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise OSError("approval audit is not a regular file")
                stream.write(canonical(event) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            _sync_dir(self.path.parent)
            self._write(pins)
            del observations["servers"][key]
            try:
                pending._write(observations)
            except OSError:
                LOG.warning("Axiom Shield saved the pins, but pending cleanup failed. Check axiom-shield doctor.")
            return len(changes)
