"""Bounded session state; callers serialize updates per engine."""
from collections import OrderedDict
from dataclasses import dataclass, field

SOURCE_LIMIT = 20


@dataclass
class Session:
    cwd: str
    turn: str = ""
    seen_hosts: set = field(default_factory=set)
    pending: dict = field(default_factory=dict)
    tracked_calls: set = field(default_factory=set)
    _sources: list = field(default_factory=list)
    _provisional: dict = field(default_factory=dict)
    _confirmed: int = 0
    _sequence: int = 0
    _owner_turns: set = field(default_factory=set)
    _last_numeric_turn: int = -1

    @property
    def tainted(self):
        return bool(self.sources_total)

    @property
    def sources_total(self):
        return self._confirmed + len(self._provisional)

    @property
    def sources(self):
        # Keep first confirmed sources even when older provisional ones are removed.
        rows = self._sources + list(self._provisional.values())
        return [source for _, source in sorted(rows)[:SOURCE_LIMIT]]

    def start_turn(self, turn, scope):
        if turn and turn not in self._owner_turns:
            if turn.isascii() and turn.isdecimal() and len(turn) <= 32:
                sequence = int(turn)
                if sequence <= self._last_numeric_turn:
                    return
                self._last_numeric_turn = sequence
            self._owner_turns.add(turn)
            self.turn = turn
            if scope == "turn":
                self._sources.clear()
                self._provisional.clear()
                self._confirmed = 0

    def _confirm(self, row):
        self._confirmed += 1
        self._sources = sorted([*self._sources, row])[:SOURCE_LIMIT]

    def note(self, source, call_id=None):
        self._sequence += 1
        row = (self._sequence, source)
        if source.provisional and call_id is not None and call_id not in self._provisional:
            self._provisional[call_id] = row
        else:
            self._confirm(row)

    def refine(self, call_id, trusted):
        row = self._provisional.pop(call_id, None)
        if row and not trusted:
            self._confirm(row)


class TaintState:
    def __init__(self, limit=1000):
        self.limit = limit
        self.sessions = OrderedDict()

    def session(self, key, cwd):
        if key not in self.sessions:
            self.sessions[key] = Session(cwd)
        self.sessions.move_to_end(key)
        if len(self.sessions) > self.limit:
            self.sessions.popitem(last=False)
        return self.sessions[key]