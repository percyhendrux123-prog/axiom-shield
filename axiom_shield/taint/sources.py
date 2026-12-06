"""Pessimistic source detection. No untrusted text is stored in Source."""
from dataclasses import dataclass
from fnmatch import fnmatchcase
import json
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


def inside_any(path, roots, cwd):
    for root in roots or (cwd,):
        try:
            resolved = (Path(cwd) / Path(root).expanduser()).resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if inside(path, resolved, cwd):
            return True
    return False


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


def trusted_kanban(result, trusted):
    if not trusted:
        return False
    try:
        data = json.loads(result, object_pairs_hook=_unique_object) if isinstance(result, str) else result
        if not isinstance(data, dict):
            return False
        if "tasks" in data:
            tasks = data["tasks"]
            metadata = {"task", "created_by", "comments", "parent_handoffs", "parents"}
            return not (metadata & data.keys()) and isinstance(tasks, list) and bool(tasks) and all(
                isinstance(task, dict) and "tasks" not in task and trusted_kanban(task, trusted) for task in tasks)
        task = data.get("task", data)
        if not isinstance(task, dict) or task.get("created_by") not in trusted:
            return False
        if {"task", "tasks"} & task.keys():
            return False
        if "created_by" in data and data["created_by"] not in trusted:
            return False
        for keys, field in (({"comments"}, "author"), ({"parent_handoffs", "parents"}, "assignee")):
            lists = [obj[key] for obj in (data, task) for key in keys if key in obj]
            if not lists or not all(isinstance(rows, list) and all(
                    isinstance(row, dict) and row.get(field) in trusted for row in rows) for rows in lists):
                return False
        return True
    except (ValueError, TypeError, RecursionError):
        return False