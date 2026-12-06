"""Hermes pre-dispatch policy and read-only registry sweep."""
from collections import Counter
import json
import logging
import os
from pathlib import Path
import re

from .adapter import RegistryAdapter
from ..pinning.gate import decide, pending_record
from ..pinning.store import PendingStore, PinStore, StoreError, resolve_pin_dir, server_key

LOG = logging.getLogger("axiom_shield.hermes.hook")
DEFAULTS = {"pin_dir": "", "scopes": ["mcp", "plugin"], "core_toolsets": [],
            "readonly_tools": ["read_file", "search_files"]}
_APPROVAL = re.compile(r"(?:\baxiom-shield\s+(?:approve|review)\b"
                       r"|\bpython(?:3(?:\.\d+)?)?\s+-m\s+axiom_shield\s+(?:approve|review)\b)")
_ENGINE_ERROR = "Axiom Shield could not verify this tool (ENGINE_ERROR). Ask the owner to check axiom-shield doctor."
_PROTECTED = "Axiom Shield blocked access to its pin store or approval command. Ask the owner to run axiom-shield review."


def _block(message):
    return {"action": "block", "message": message}


class ShieldHooks:
    def __init__(self, config=None, *, adapter=None, config_error=False):
        self.config = {**DEFAULTS, **(config or {})}
        self.adapter = adapter if adapter is not None else RegistryAdapter()
        self.config_error = config_error

    def _directory(self):
        if self.config_error or not isinstance(self.config["pin_dir"], str):
            raise ValueError("Invalid Shield settings")
        for key in ("scopes", "core_toolsets", "readonly_tools"):
            values = self.config[key]
            if not isinstance(values, (list, tuple)) or any(not isinstance(value, str) for value in values):
                raise ValueError("Invalid Shield settings")
        if set(self.config["scopes"]) - {"mcp", "plugin"}:
            raise ValueError("Invalid Shield scopes")
        return resolve_pin_dir(self.config["pin_dir"])

    def _guard(self, tool_name, args, directory):
        serialized = json.dumps(args, ensure_ascii=False)
        if tool_name in {"terminal", "execute_code"} and _APPROVAL.search(serialized):
            return True
        if tool_name in self.config["readonly_tools"]:
            return False
        configured = os.environ.get("AXIOM_SHIELD_PIN_DIR") or self.config["pin_dir"] or "~/.config/axiom-shield"
        spellings = {str(directory), str(Path(configured).expanduser().absolute())}
        for path in tuple(spellings):
            relative = Path(path)
            home = Path.home()
            if home in relative.parents:
                spellings.add(f"~/{relative.relative_to(home)}")
        return any(path in serialized or json.dumps(path, ensure_ascii=False)[1:-1] in serialized for path in spellings)

    def _classify(self, tool_name):
        return self.adapter.classify(tool_name, scopes=self.config["scopes"], core_toolsets=self.config["core_toolsets"])

    def pre_tool_call(self, tool_name, args, **kw):
        try:
            directory = self._directory()
            if self._guard(tool_name, args, directory):
                return _block(_PROTECTED)
            classified = self._classify(tool_name)
            if classified is None:
                return None
            kind, server, definition = classified
            decision = decide("hermes", kind, server, tool_name, definition, PinStore(directory).load())
            if decision.pending_entry is not None:
                PendingStore(directory).record(decision.pending_entry)
            return None if decision.action == "allow" else _block(decision.message)
        except StoreError as exc:
            return _block(str(exc))
        except Exception:
            return _block(_ENGINE_ERROR)

    def on_session_start(self, **kw):
        counts = Counter()
        try:
            directory = self._directory()
            pins = PinStore(directory).load()
            pending, seen = [], set()
            for name in self.adapter.names():
                try:
                    classified = self._classify(name)
                    if classified is None:
                        continue
                    kind, server, definition = classified
                    seen.add((f"hermes:{kind}:{server}", name))
                    result = decide("hermes", kind, server, name, definition, pins)
                    counts[result.code] += 1
                    if result.pending_entry is not None:
                        pending.append(result.pending_entry)
                except Exception:
                    counts["ENGINE_ERROR"] += 1
            # Incomplete inventory is not evidence of removal.
            if not counts["ENGINE_ERROR"]:
                for record in pins["servers"].values():
                    if record["host"] != "hermes" or record["kind"] not in self.config["scopes"]:
                        continue
                    for name, tool in record["tools"].items():
                        if (server_key(record), name) not in seen:
                            counts["removed"] += 1
                            pending.append(pending_record("hermes", record["kind"], record["server"], name, None,
                                                          "removed", tool["definition"], schema_source=tool["schema_source"],
                                                          transport=record["transport"], origin=record["origin"]))
            PendingStore(directory).record(*pending)
        except StoreError:
            counts["STORE_ERROR"] += 1
        except Exception:
            counts["ENGINE_ERROR"] += 1
        LOG.warning("Axiom Shield registry sweep: %s", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "no in-scope tools")
