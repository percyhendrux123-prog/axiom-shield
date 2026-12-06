"""Walk outbound argument strings and keys without flattening unrelated fields."""
import json
import re

from .decode import LIMIT, ScanError
from .secrets import scan

_CREDENTIAL = re.compile(r'(?:authorization|[\w.-]*(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|password))\Z', re.I | re.ASCII)


def scan_args(tool, args, settings, store):
    del tool, settings  # Same scanner for every argument envelope.
    strings = size = nodes = 0
    findings = {}

    def visit(value, depth):
        nonlocal strings, size, nodes
        nodes += 1
        if depth > 10 or nodes > 16000:
            raise ScanError('Exit argument depth or node limit')
        if isinstance(value, str):
            strings += 1
            length = len(value.encode('utf-8'))
            size += length
            if strings > 2000 or size > 4 * LIMIT or length > LIMIT:
                raise ScanError('Exit argument size limit')
            for finding in scan(value, store):
                findings.setdefault((finding.kind, finding.rule, finding.label), finding)
            if value.lstrip().startswith(('[', '{')):
                try:
                    doc = json.loads(value)
                except json.JSONDecodeError:
                    return
                visit(doc, depth + 1)
        elif isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ScanError('Invalid argument key')
                visit(key, depth + 1)
                visit(item, depth + 1)
                if isinstance(item, str) and len(key) <= 150 and _CREDENTIAL.fullmatch(key):
                    for finding in scan(f'{key}: {item}', store, json_views=False):
                        findings.setdefault((finding.kind, finding.rule, finding.label), finding)
        elif isinstance(value, list):
            for item in value:
                visit(item, depth + 1)
        elif value is not None and type(value) not in (int, float, bool):
            raise ScanError('Invalid argument structure')

    if not isinstance(args, dict):
        raise ScanError('Invalid argument envelope')
    visit(args, 0)
    return list(findings.values())
