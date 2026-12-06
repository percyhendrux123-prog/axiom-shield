"""Read live registry definitions without importing the host at import time."""
from copy import deepcopy


class RegistryAdapter:
    def __init__(self, *, toolset=None, schema=None, names=None, core_toolsets=None, builtin=None):
        self._toolset, self._schema, self._names = toolset, schema, names
        self._core = core_toolsets
        self._builtin = builtin

    @staticmethod
    def _registry():
        from tools.registry import registry
        return registry

    def names(self):
        return tuple((self._names or self._registry().get_all_tool_names)())

    def _is_builtin(self, name):
        if self._builtin is not None:
            return self._builtin(name)
        registry = self._registry()
        lookup, check = getattr(registry, 'get_entry', None), getattr(registry, 'is_builtin', None)
        entry = lookup(name) if callable(lookup) and callable(check) else None
        return entry is not None and check(entry)

    def classify(self, name, *, scopes=("mcp", "plugin"), core_toolsets=()):
        group = (self._toolset or self._registry().get_toolset_for_tool)(name)
        if not isinstance(group, str) or not group:
            raise ValueError("Registry did not classify this tool")
        if group.startswith("mcp-"):
            kind, server = "mcp", group.removeprefix("mcp-")
        else:
            core = self._core
            if core is None:
                try:
                    from toolsets import TOOLSETS
                except ImportError:
                    TOOLSETS = {}
                core = TOOLSETS
            if group in core_toolsets or (group in core and self._is_builtin(name)):
                return None
            kind, server = "plugin", group
        if kind not in scopes:
            return None
        schema = (self._schema or self._registry().get_schema)(name)
        if isinstance(schema, dict) and schema.get("type") == "function":
            schema = schema.get("function")
        if not server or not isinstance(schema, dict):
            raise ValueError("Registry did not expose a live definition")
        return kind, server, {"name": name, "description": schema.get("description", ""),
                              "input_schema": deepcopy(schema.get("parameters"))}
