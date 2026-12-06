"""Version 1 tool pin decision table. Pure; callers persist pending entries."""
from dataclasses import dataclass
from datetime import datetime, timezone

from .canonical import fingerprint, server_fingerprint
from .diff import definition_diff
from .scan import definition_warnings, visible


@dataclass(frozen=True)
class Decision:
    action: str
    code: str
    message: str = ""
    pending_entry: dict | None = None


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def validate_definition(tool_name, definition):
    if (not isinstance(definition, dict) or set(definition) != {"name", "description", "input_schema"}
            or not isinstance(tool_name, str) or not tool_name or definition["name"] != tool_name
            or not isinstance(definition["description"], str)
            or not (definition["input_schema"] is None or isinstance(definition["input_schema"], dict))):
        raise ValueError("Invalid tool definition")


def pending_record(host, kind, server, name, definition, change, approved=None, *,
                   schema_source="registry", transport=None, origin=None):
    observed = definition if definition is not None else approved
    tool = {"fingerprint": fingerprint(observed), "definition": observed, "schema_source": schema_source,
            "warnings_at_approval": definition_warnings(observed), "change": change,
            "observed_at": timestamp(), "diff": definition_diff(approved, definition)}
    tools = {name: tool}
    return {"host": host, "kind": kind, "server": server, "transport": transport, "origin": origin,
            "approved_at": None, "server_fingerprint": server_fingerprint(tools), "tools": tools}


def decide(host, kind, server, tool_name, observed_definition, pins, *,
           schema_source="registry", transport=None, origin=None):
    if kind not in {"mcp", "plugin"}:
        return Decision("allow", "OUT_OF_SCOPE")
    if not isinstance(pins, dict) or type(pins.get("version")) is not int or pins["version"] != 1 or not isinstance(pins.get("servers"), dict):
        return Decision("block", "STORE_ERROR", "Axiom Shield could not read pins.json. Ask the owner to run axiom-shield doctor.")
    try:
        validate_definition(tool_name, observed_definition)
        pinned_server = pins["servers"].get(f"{host}:{kind}:{server}")
        pinned = None if pinned_server is None else pinned_server["tools"].get(tool_name)
        if pinned_server is None:
            code, change, why = "UNPINNED_SERVER", "new_server", "is from a server not yet approved"
        elif pinned is None:
            code, change, why = "NEW_TOOL", "new_tool", "is new on an approved server"
        elif pinned["fingerprint"] == fingerprint(observed_definition):
            return Decision("allow", "PINNED_OK")
        else:
            code, change, why = "CHANGED", "changed", "changed since the owner approved it"
        command = "/shield" if host == "claude-code" else "axiom-shield review"
        name = visible(tool_name).replace("\n", " ").replace("\t", " ")
        return Decision("block", code,
                        f"Axiom Shield blocked {name}: its definition {why}. Do not retry or work around this. "
                        f"Tell the owner to run {command} and look at the diff.",
                        pending_record(host, kind, server, tool_name, observed_definition, change,
                                       None if pinned is None else pinned["definition"], schema_source=schema_source,
                                       transport=transport, origin=origin))
    except (TypeError, ValueError, KeyError, RecursionError):
        return Decision("block", "ENGINE_ERROR", "Axiom Shield could not verify this tool (ENGINE_ERROR).")
