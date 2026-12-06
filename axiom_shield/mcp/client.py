"""Minimal newline-delimited JSON-RPC client, only for owner-started local stdio servers."""
import json
import os
import selectors
import signal
import subprocess
import time

from ..pinning.gate import validate_definition

PROTOCOL = "2025-06-18"
_MAX_LINE = 4 * 1024 * 1024


class MCPError(ValueError):
    pass


class _RPC:
    def __init__(self, process, deadline):
        self.process, self.deadline = process, deadline
        self.buffer = bytearray()
        self.message_id = 0

    def _select(self, fd, events):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise MCPError("stdio handshake or tools/list timed out")
        with selectors.DefaultSelector() as selector:
            selector.register(fd, events)
            if not selector.select(remaining):
                raise MCPError("stdio handshake or tools/list timed out")

    def send(self, method, params, message_id=None):
        payload = {"jsonrpc": "2.0", "method": method, "params": params}
        if message_id is not None:
            payload["id"] = message_id
        data = memoryview(json.dumps(payload).encode("utf-8") + b"\n")
        fd = self.process.stdin.fileno()
        while data:
            self._select(fd, selectors.EVENT_WRITE)
            try:
                data = data[os.write(fd, data):]
            except BlockingIOError:
                continue

    def _receive(self):
        fd = self.process.stdout.fileno()
        while True:
            if time.monotonic() >= self.deadline:
                raise MCPError("stdio handshake or tools/list timed out")
            split = self.buffer.find(b"\n")
            if split >= 0:
                data = self.buffer[:split]
                del self.buffer[:split + 1]
                msg = json.loads(data.decode("utf-8"))
                if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                    raise MCPError("invalid JSON-RPC message")
                return msg
            self._select(fd, selectors.EVENT_READ)
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                raise MCPError("stdio server closed its output")
            self.buffer.extend(chunk)
            if len(self.buffer) > _MAX_LINE:
                raise MCPError("oversized stdio reply")

    def request(self, method, params):
        self.message_id += 1
        self.send(method, params, self.message_id)
        while True:
            response = self._receive()
            if type(response.get("id")) is int and response["id"] == self.message_id and "method" not in response:
                if "error" in response or not isinstance(response.get("result"), dict):
                    raise MCPError(f"stdio server rejected {method}")
                return response["result"]


def list_tools(argv, *, timeout=10):
    """Start a command without a shell, list definitions, and kill the child on every exit."""
    deadline = time.monotonic() + timeout
    try:
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              bufsize=0, start_new_session=True) as process:
            try:
                os.set_blocking(process.stdin.fileno(), False)
                os.set_blocking(process.stdout.fileno(), False)
                rpc = _RPC(process, deadline)
                result = rpc.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                                   "clientInfo": {"name": "axiom-shield", "version": "0.1.0"}})
                if result.get("protocolVersion") != PROTOCOL:
                    raise MCPError("unsupported stdio protocol version")
                rpc.send("notifications/initialized", {})
                tools, cursors, params = {}, set(), {}
                while True:
                    result = rpc.request("tools/list", params)
                    for tool in result["tools"]:
                        name = tool["name"]
                        definition = {"name": name, "description": tool.get("description", ""),
                                      "input_schema": tool["inputSchema"]}
                        validate_definition(name, definition)
                        if name in tools:
                            raise MCPError("duplicate tool in tools/list")
                        tools[name] = definition
                    cursor = result.get("nextCursor")
                    if cursor is None:
                        return list(tools.values())
                    if not isinstance(cursor, str) or cursor in cursors:
                        raise MCPError("invalid or repeated tools/list cursor")
                    cursors.add(cursor)
                    params = {"cursor": cursor}
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
    except MCPError:
        raise
    except (OSError, TypeError, ValueError, KeyError, AttributeError, RecursionError):
        raise MCPError("Could not list tool definitions from the stdio server") from None
