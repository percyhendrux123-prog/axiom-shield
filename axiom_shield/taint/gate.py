"""One approval table, reused by live hooks and offline trace replay."""
from dataclasses import dataclass, fields
from pathlib import Path

from ..vendor.standing_policy import WRITE_TOOLS, classify, local_write, patch_ops
from .hosts import UNPARSED, hosts_of, normalize_host, quiet_fetch
from .sources import shell_fetch, workspace_roots

PRIORITY = ("send", "spend", "scrub", "spin", "shell", "write", "unknown")
PRESETS = ("strict", "quiet", "narrow")
NARROW = {"send", "spend", "scrub"}
SAFE = {"read", "local_write"}
ERROR_MESSAGE = "Axiom Shield: could not verify taint policy (TAINT_ENGINE_ERROR). Approve only if you asked for this."


@dataclass(frozen=True)
class Settings:
    modules: tuple = ("pinning", "taint")
    preset: str = "strict"
    taint_scope: str = "turn"
    workspace_roots: tuple = ()
    allowed_hosts: tuple = ()
    trusted_mcp_servers: tuple = ()
    trusted_toolsets: tuple = ()
    trusted_agents: tuple = ()
    extra_sources: tuple = ()

    @classmethod
    def defaults(cls):
        return {f.name: list(f.default) if isinstance(f.default, tuple) else f.default for f in fields(cls)}

    @classmethod
    def load(cls, config):
        values = {**cls.defaults(), **config}
        if values["preset"] not in PRESETS or values["taint_scope"] not in ("turn", "session"):
            raise ValueError("Invalid taint preset or scope")
        for name, default in cls.defaults().items():
            value = values[name]
            if isinstance(default, list):
                if not isinstance(value, (tuple, list)) or any(not isinstance(item, str) or not item or "\0" in item for item in value):
                    raise ValueError("Invalid taint list")
                values[name] = tuple(value)
        if set(values["modules"]) - {"pinning", "taint"}:
            raise ValueError("Invalid module")
        hosts = []
        for item in values["allowed_hosts"]:
            prefix = "*." if item.startswith("*.") else ""
            host = normalize_host(item[len(prefix):])
            if host == UNPARSED or (prefix and ":" in host):
                raise ValueError("Invalid allowed host")
            hosts.append(prefix + host)
        values["allowed_hosts"] = tuple(hosts)
        return cls(**values)


def _known(host, state, settings):
    return host != UNPARSED and (host in state.seen_hosts or any(
        host == item or (item.startswith("*.") and host.endswith(item[1:])) for item in settings.allowed_hosts))


def _local(tool, args, state, settings):
    if tool not in WRITE_TOOLS:
        return False
    return any(local_write(args, root, state.cwd) for root in workspace_roots(settings.workspace_roots, state.cwd))


AGENT_CONFIG_SEGMENTS = {"agents.md", "claude.md", ".hermes.md", ".claude", ".hermes", ".zshrc", ".bashrc", ".profile"}


def _resolve_write_path(path):
    """Only a demonstrably absent entry may inherit its parent's real path."""
    try:
        return path.resolve(strict=True)
    except FileNotFoundError:
        try:
            path.lstat()
        except FileNotFoundError:
            if path == path.parent:
                raise
            parent = _resolve_write_path(path.parent)
            return parent.parent if path.name == ".." else parent / path.name
        raise  # The entry exists; a dangling symlink is not a new file.


def _agent_config_write(args, cwd):
    def protected(path, home):
        parts = tuple(part.lower() for part in path.parts)
        launch = tuple(part.lower() for part in (home / "Library/LaunchAgents").parts)
        return (bool(AGENT_CONFIG_SEGMENTS.intersection(parts)) or (".git", "hooks") in zip(parts, parts[1:])
                or parts[:len(launch)] == launch)

    targets = patch_ops(args.get("patch"))[0]
    if "path" in args or "file_path" in args or not targets:
        targets.append(args.get("path", args.get("file_path")))
    home = Path.home()
    unknown = False
    for target in targets:
        if not isinstance(target, str) or not target or "\0" in target:
            unknown = True
            continue
        try:
            path = Path(cwd) / Path(target).expanduser()
            if protected(path, home):
                return True
            if protected(_resolve_write_path(path), home.resolve()):
                return True
        except (OSError, RuntimeError, ValueError):
            unknown = True
    return None if unknown else False


@dataclass(frozen=True)
class TaintDecision:
    action: str
    code: str
    categories: tuple = ()
    new_hosts: tuple = ()
    message: str = ""
    rule_key: str = ""
    hosts: tuple = ()


def engine_error(categories=(), safe=False):
    if safe:
        return TaintDecision("allow", "TAINTED_OK", tuple(sorted(categories)))
    return TaintDecision("approve", "TAINT_ENGINE_ERROR", tuple(sorted(categories)), message=ERROR_MESSAGE,
                         rule_key="axiom-shield:taint:TAINT_ENGINE_ERROR:-")


def decide_taint(tool, args, state, settings):
    categories, effective = set(), set()
    try:
        categories = classify(tool, args)
        effective = set(categories)
        agent_config = _agent_config_write(args, state.cwd) if tool in WRITE_TOOLS else False
        if "write" in categories and agent_config is False and _local(tool, args, state, settings):
            effective = effective - {"write"} | {"local_write"}
        hosts = tuple(sorted(hosts_of(tool, args)))
        ordered = tuple(sorted(categories))
        if not state.tainted:
            return TaintDecision("allow", "CLEAN", ordered, hosts=hosts)
        if agent_config is None and settings.preset == "narrow":
            return engine_error(categories)
        new = tuple(host for host in hosts if not _known(host, state, settings))
        if settings.preset == "quiet":
            if effective == {"read"} and quiet_fetch(tool, args):
                new = ()
            if effective - SAFE == {"shell"} and not shell_fetch(args, settings.workspace_roots, state.cwd):
                effective.remove("shell")
        gated = effective if settings.preset != "narrow" else effective & (NARROW | ({"write"} if agent_config else set()))
        category = next((item for item in PRIORITY if item in gated), None)
        if not category and not new:
            return TaintDecision("allow", "TAINTED_OK", ordered, hosts=hosts)
        code = f"TAINTED_{category.upper()}" if category else "TAINTED_NEW_HOST"
        source = state.sources[0]
        intent = category or f"reach new host {new[0]}"
        message = (f"Axiom Shield: this session read untrusted input ({source.kind} via {source.tool}, "
                   f"{state.sources_total} source(s)) and now wants to {intent}. Approve only if you asked for this.")
        return TaintDecision("approve", code, ordered, new, message,
                             f"axiom-shield:taint:{code}:{new[0] if new else '-'}", hosts)
    except Exception:
        return engine_error(categories, bool(effective) and effective <= SAFE)