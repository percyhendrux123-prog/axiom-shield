"""Pessimistic source detection. No untrusted text is stored in Source."""
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import cache
import json
import logging
from pathlib import Path
import re

from ..pinning.canonical import fingerprint
from ..pinning.gate import timestamp
from ..pinning.store import _unique_object
from ..vendor.standing_policy import inside
from .hosts import SEPARATOR, SHELL_TOOLS, command_text, shell_words

_WEB = {"web_search", "web_extract", "x_search", "computer_use", "drive_preview", "desktop_preview"}
_CURATED = {"memory", "skill_view", "skills_list", "todo_list", "clarify", "write_file", "patch"}
_MESSAGE = ("*email*", "*gmail*", "*imessage*", "*inbox*", "*_messages*", "*front_desk*")
_KANBAN = {"kanban_show", "kanban_list", "kanban_attachments"}
_FETCH = re.compile(r"\b(?:curl|wget|urllib)\b|https?://|\bgh\s+(?:api|(?:issue|pr)\s+view)\b|"
                    r"\bgit\s+(?:clone|fetch|pull)\b|\b(?:ssh|scp|sftp|nc)\s|\brsync\s+[^\n]*:|"
                    r"\bpython(?:3(?:\.\d+)?)?\s+-m\s+http|\brequests\.|\bfetch\(", re.I)


@dataclass(frozen=True)
class Source:
    kind: str
    tool: str
    args_sha256: str
    at: str
    provisional: bool = False


@dataclass(frozen=True)
class SourceContext:
    settings: object
    cwd: str
    provenance: tuple = None  # (M3 kind, registry server/toolset)


@cache
def _warn_broad_workspace():
    logging.getLogger(__name__).warning("Axiom Shield ignored a home or filesystem-root workspace; configure a project workspace_roots entry.")


def workspace_roots(roots, cwd):
    home = Path.home().resolve()
    for root in roots or (cwd,):
        try:
            resolved = (Path(cwd) / Path(root).expanduser()).resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if resolved == home or resolved == Path(resolved.anchor):
            _warn_broad_workspace()
            continue
        yield resolved


def inside_any(path, roots, cwd):
    return any(inside(path, root, cwd) for root in workspace_roots(roots, cwd))


def shell_fetch(args, roots, cwd):
    text = command_text(args)
    if _FETCH.search(text):
        return True
    reader = False
    words = shell_words(text)
    for i, word in enumerate(words):
        if SEPARATOR.fullmatch(word):
            reader = False
        elif word.rsplit("/", 1)[-1] in {"cat", "head", "tail", "less", "grep"}:
            reader = True
        elif word.rsplit("/", 1)[-1] == "sed":
            reader = words[i + 1:i + 2] == ["-n"]
        elif reader and word.startswith(("/", "~")) and not inside_any(word, roots, cwd):
            return True
    return False


def _path(tool, args, cwd):
    for key in ("path", "file_path"):
        if key in args and args[key] is not None:
            return args[key]
    if tool == "search_files":
        pattern = args.get("pattern")
        if isinstance(pattern, str) and "/" in pattern:
            return pattern.rsplit("/", 1)[0] or "/"
        return cwd
    return None


def _source_kind(tool, args, ctx):
    settings = ctx.settings
    if tool in _WEB or tool.startswith("browser_"):
        return "web"
    if tool in {"vision_analyze", "video_analyze"} and any(
            isinstance(args.get(key), str) and re.match(r"https?://", args[key], re.I)
            for key in ("image_url", "video_url", "url", "target", "path")):
        return "web"
    if tool in {"read_file", "search_files"} and not inside_any(
            _path(tool, args, ctx.cwd), settings.workspace_roots, ctx.cwd):
        return "file_outside"
    if tool in SHELL_TOOLS and shell_fetch(args, settings.workspace_roots, ctx.cwd):
        return "shell_fetch"
    if tool in _KANBAN or tool == "delegate_task":
        return "agent_text"
    if ((tool == "send_message" and args.get("action") in {"read", "list"})
            or tool in {"chat_history_lookup", "session_search", "react_to_message"}
            or any(fnmatchcase(tool.lower(), item) for item in _MESSAGE)):
        return "messages"
    kind, server = ctx.provenance or (None, None)
    if kind != "mcp":
        mcp = re.match(r"^mcp__(.+?)__", tool) or re.match(r"^mcp_([^_]+)_", tool)
        if tool.startswith("mcp_"):
            kind, server = "mcp", mcp[1] if mcp else None
    if kind == "mcp" and server not in settings.trusted_mcp_servers:
        return "mcp"
    if kind == "plugin" and server not in settings.trusted_toolsets:
        return "plugin_tool"
    if any(fnmatchcase(tool, pattern) for pattern in settings.extra_sources):
        return "extra"
    return None


def is_source(tool, args, ctx):
    if tool in _CURATED:
        return None
    kind = _source_kind(tool, args, ctx)
    if kind:
        return Source(kind, tool, fingerprint(args), timestamp(), tool in _KANBAN)
    return None


_BOARD_FIELDS = set("task parents unsatisfied_parents children comments events runs worker_context".split())
_TASK_FIELDS = set(("id title body status assignee tenant priority workspace_kind workspace_path created_by "
                    "created_at started_at completed_at result current_run_id model_override provider_override "
                    "completion_contract last_failure_error").split())
_RUN_FIELDS = set("id profile status outcome summary error metadata started_at ended_at".split())
_RUN_METADATA = {"tests", "tests_run", "changed_files", "decisions", "findings", "review_outcome"}
_EVENT_FIELDS = set("kind payload created_at run_id".split())
_EVENT_PAYLOADS = {
    "created": set(("assignee status parents creator_task_id tenant workspace_kind workspace_path branch_name "
                    "project_id skills goal_mode model_override provider_override").split()),
    "claimed": {"lock", "expires", "run_id"},
    "spawned": {"pid", "started_at", "run_id"},
    "owner_admitted": {"db", "session_id", "request_id", "pid", "birth"},
    "worker_bound": {"pid", "claim_lock", "birth"},
    "commented": {"author", "len"},
    "linked": {"parent", "child"},
    "unlinked": {"parent", "child"},
    "promoted": set(),
    "heartbeat": {"note"},
    "worker_result": {"pid", "claim_lock", "exit_code", "last_output"},
}
_TASK_ID = re.compile(r"t_[0-9a-f]{8}")


def _shape(value, fields):
    return isinstance(value, dict) and value.keys() <= fields


def _ids(value):
    return isinstance(value, list) and all(isinstance(item, str) and _TASK_ID.fullmatch(item) for item in value)


def _scalar(value):
    return value is None or isinstance(value, (str, int, float, bool))


def _string_list(value):
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _run_value(key, value):
    if key != "metadata" or value is None:
        return _scalar(value)
    return _shape(value, _RUN_METADATA) and all(_scalar(item) or _string_list(item) for item in value.values())


def _event(row, trusted, run_ids):
    if not _shape(row, _EVENT_FIELDS) or row.get("kind") not in _EVENT_PAYLOADS:
        return False
    kind = row["kind"]
    payload = row.get("payload")
    if not _scalar(row.get("created_at")) or (row.get("run_id") is not None and type(row["run_id"]) is not int):
        return False
    if payload is None:
        return kind in {"heartbeat", "promoted"}
    if kind in {"heartbeat", "worker_result"} and row.get("run_id") not in run_ids:
        return False
    if not _shape(payload, _EVENT_PAYLOADS[kind]):
        return False
    if kind == "created" and payload.get("assignee") not in trusted or kind == "commented" and payload.get("author") not in trusted:
        return False
    return all(
        _ids(value) if key == "parents"
        else (value is None or _string_list(value)) if key == "skills"
        else _ids([value]) if key in {"parent", "child"}
        else _scalar(value) for key, value in payload.items())


def trusted_kanban(result, trusted):
    if not trusted:
        return False
    try:
        data = json.loads(result, object_pairs_hook=_unique_object) if isinstance(result, str) else result
        if not _shape(data, _BOARD_FIELDS) or not isinstance(data.get("worker_context"), str):
            return False
        task = data.get("task")
        if (not _shape(task, _TASK_FIELDS) or not all(_scalar(value) for value in task.values())
                or any(task.get(field) not in trusted for field in ("created_by", "assignee"))):
            return False
        if not _ids(data.get("parents")) or not _ids(data.get("children")):
            return False
        waiting = data.get("unsatisfied_parents", [])
        if not isinstance(waiting, list) or not all(_shape(row, {"id", "status"}) and
                _ids([row.get("id")]) and isinstance(row.get("status"), str) for row in waiting):
            return False
        comments, runs, events = (data.get(key) for key in ("comments", "runs", "events"))
        if not isinstance(comments, list) or not all(_shape(row, {"author", "body", "created_at"}) and
                row.get("author") in trusted and all(map(_scalar, row.values())) for row in comments):
            return False
        if not isinstance(runs, list) or not all(_shape(row, _RUN_FIELDS) and row.get("profile") in trusted and
                all(_run_value(*item) for item in row.items()) for row in runs):
            return False
        run_ids = {row["id"] for row in runs if type(row.get("id")) is int}
        return isinstance(events, list) and all(_event(row, trusted, run_ids) for row in events)
    except (ValueError, TypeError, RecursionError):
        return False