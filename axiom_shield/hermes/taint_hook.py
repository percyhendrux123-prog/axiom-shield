"""Hermes adapter for M1. A directive requests native approval, not a grant."""
from dataclasses import dataclass
import logging
from pathlib import Path
from threading import RLock

from ..pinning.gate import timestamp
from ..pinning.store import resolve_pin_dir
from ..taint.gate import SAFE, decide_taint, engine_error
from ..taint.hosts import UNPARSED
from ..taint.log import TaintLog, audit_record, digest
from ..taint.sources import Source, SourceContext, is_source, trusted_kanban
from ..taint.state import TaintState

LOG = logging.getLogger(__name__)
REFUSED = {"refused", "denied", "blocked", "rejected", "cancelled", "canceled"}
RAN = {"ran", "ok", "success", "completed"}


@dataclass
class _Pending:
    tool: str
    digest: str
    hosts: tuple
    audit: dict
    provisional: bool


class TaintHooks:
    def __init__(self, settings, pin_dir, *, provenance):
        self.settings = settings
        self.pin_dir = pin_dir
        self.provenance = provenance
        self.state = TaintState()
        self.lock = RLock()

    @staticmethod
    def _session_id(kw):
        return str(kw.get("session_id") or kw.get("task_id") or "")

    def _session(self, key, kw):
        return self.state.session(key, str(kw.get("cwd") or Path.cwd()))

    def on_session_start(self, **kw):
        with self.lock:
            self._session(self._session_id(kw), kw)

    def pre_llm_call(self, **kw):
        turn, user = kw.get("turn_id"), kw.get("user_message")
        if turn is not None and isinstance(user, str) and user.strip():
            with self.lock:
                self._session(self._session_id(kw), kw).start_turn(str(turn), self.settings.taint_scope)

    def _append(self, record):
        TaintLog(resolve_pin_dir(self.pin_dir)).append(record)

    def pre_tool_call(self, tool_name, args, **kw):
        key = self._session_id(kw)
        call_id = kw.get("tool_call_id")
        call_id = str(call_id) if call_id is not None else None
        with self.lock:
            session = self._session(key, kw)
            decision = decide_taint(tool_name, args, session, self.settings)
            old = session.pending.pop(call_id, None)
            if old and old.provisional:
                session.refine(call_id, False)
            try:
                provenance = self.provenance(tool_name)
                ctx = SourceContext(self.settings, session.cwd, provenance[:2] if provenance else None)
                source = is_source(tool_name, args, ctx)
            except Exception:
                source = Source("engine_error", tool_name, digest(args), timestamp())
                if decision.action != "approve":
                    # Only retain the verified read/local-write exception.
                    safe = bool(decision.categories) and set(decision.categories) <= SAFE
                    decision = engine_error(decision.categories, safe)
            audit = None
            args_hash = digest(args) if call_id is not None or decision.action == "approve" else None
            if decision.action == "approve":
                audit = audit_record(key, session, call_id, tool_name, args_hash, decision, self.settings)
            if source:
                session.note(source, call_id)
            hosts = tuple(h for h in decision.hosts if h != UNPARSED) if decision.code == "CLEAN" or audit else ()
            provisional = bool(source and source.provisional)
            if call_id is not None and (hosts or provisional or audit):
                if len(session.pending) >= 1000:
                    expired = next(iter(session.pending))
                    session.pending.pop(expired)
                    session.refine(expired, False)
                session.pending[call_id] = _Pending(tool_name, args_hash, hosts, audit, provisional)
        if audit is not None:
            try:
                self._append(audit)
            except (OSError, TypeError, ValueError, RecursionError):
                LOG.warning("Axiom Shield could not append the taint decision; holding for approval.")
                decision = engine_error(decision.categories)
            return {"action": "approve", "message": decision.message, "rule_key": decision.rule_key}
        return None

    def post_tool_call(self, tool_name, args=None, result=None, status=None, **kw):
        key, call_id = self._session_id(kw), kw.get("tool_call_id")
        if call_id is None:
            return
        call_id = str(call_id)
        status = str(status or "").lower()
        with self.lock:
            session = self.state.sessions.get(key)
            pending = session.pending.get(call_id) if session else None
            if pending is None or pending.tool != tool_name:
                return
            session.pending.pop(call_id)
            ran = status in RAN
            same_args = pending.digest is not None and pending.digest == digest(args)
            if pending.provisional:
                session.refine(call_id, same_args and status not in REFUSED and trusted_kanban(result, self.settings.trusted_agents))
            if ran and same_args:
                session.seen_hosts.update(pending.hosts)
        if pending.audit and (ran or status in REFUSED):
            try:
                self._append({**pending.audit, "at": timestamp(), "outcome": "ran" if ran else "refused"})
            except (OSError, TypeError, ValueError, RecursionError):
                LOG.warning("Axiom Shield could not append the taint outcome.")