"""Decisions for the tool boundary; no argument mutations."""
from dataclasses import dataclass
from pathlib import Path
import re

from ..taint.gate import Settings as TaintSettings, _local
from ..taint.hosts import UNPARSED, hosts_of, normalize_host
from ..vendor.standing_policy import READ_TOOLS, classify
from .args import scan_args
from .decode import LIMIT
from .secrets import SECRET_RULES, scan

PRESETS = ('quiet', 'strict')
MODULES = ('pinning', 'taint', 'exit')
ENGINE_ERROR = 'Axiom Shield could not inspect this call (EXIT_ENGINE_ERROR). Nothing was sent.'


@dataclass(frozen=True)
class ExitSettings:
    exit_preset: str = 'quiet'
    reply_guard: str = 'hold'
    secret_policy: str = 'block'
    alert_command: tuple = ()
    canary_dir: str = ''
    allowed_hosts_file: str = ''
    allowed_hosts: tuple = ()
    workspace_roots: tuple = ()

    @classmethod
    def defaults(cls):
        return {'exit_preset': 'quiet', 'reply_guard': 'hold', 'secret_policy': 'block',
                'alert_command': [], 'canary_dir': '', 'allowed_hosts_file': ''}

    @classmethod
    def load(cls, config, *, allowed_hosts=(), workspace_roots=()):
        values = {**cls.defaults(), **config}
        if (values['exit_preset'] not in PRESETS or values['reply_guard'] not in ('hold', 'after', 'off') or
                values['secret_policy'] not in ('block', 'ask')):
            raise ValueError('Invalid exit policy')
        if any(not isinstance(values[k], str) or '\0' in values[k] for k in ('canary_dir', 'allowed_hosts_file')):
            raise ValueError('Invalid exit path')
        command = values['alert_command']
        if not isinstance(command, (list, tuple)) or any(not isinstance(x, str) or not x or '\0' in x for x in command):
            raise ValueError('Invalid exit alert command')
        hosts = list(allowed_hosts)
        if values['allowed_hosts_file']:
            with Path(values['allowed_hosts_file']).expanduser().open('rb') as stream:
                data = stream.read(LIMIT + 1)
            if len(data) > LIMIT:
                raise ValueError('Exit allow file too large')
            for row in data.decode('utf-8').splitlines():
                row = row.split('#', 1)[0].strip()
                if not row:
                    continue
                host = normalize_host(row)
                if host == UNPARSED:
                    raise ValueError('Invalid host in exit allow file')
                hosts.append(host)
        return cls(**{**values, 'alert_command': tuple(command)}, allowed_hosts=tuple(dict.fromkeys(hosts)),
                   workspace_roots=tuple(workspace_roots))


@dataclass(frozen=True)
class ExitDecision:
    action: str
    code: str
    findings: tuple = ()
    message: str = ''
    hosts: tuple = ()


def engine_error(local=False):
    return ExitDecision('allow' if local else 'block', 'EXIT_ENGINE_ERROR', message='' if local else ENGINE_ERROR)


def decide_exit(tool, args, settings, store, *, cwd='/fixture/work', native=True, store_error=False):
    # Do not promote read-looking names from an MCP/plugin to local read.
    local = False
    try:
        categories = classify(tool, args)
        from types import SimpleNamespace
        local_write = native and categories == {'write'} and _local(tool, args, SimpleNamespace(cwd=cwd), settings)
        read = native and tool in READ_TOOLS and categories == {'read'}
        local = local_write or read
        if store_error:
            return engine_error(local and tool not in {'web_search', 'web_extract', 'vision_analyze'})
        if read and tool not in {'web_search', 'web_extract', 'vision_analyze'}:
            # A URL in literal file search text does not make read_file a network tool;
            # the hard-secret branch below still uses Standing's host context.
            local_read = True
        else:
            local_read = False
        findings = tuple(scan_args(tool, args, settings, store))
        hosts = tuple(sorted(hosts_of(tool, args)))
        if not findings:
            return ExitDecision('allow', 'EXIT_CLEAN')
        safe_hosts = tuple(host for host in hosts if not scan(host, store))
        canary = next((f for f in findings if f.kind.startswith('canary_')), None)
        hard = next((f for f in findings if f.kind == 'secret'), None)
        soft = next((f for f in findings if f.kind == 'secret_soft'), None)
        if canary:
            if local_read or local_write:
                return ExitDecision('allow', 'EXIT_CANARY_LOCAL', findings, hosts=safe_hosts)
            label = canary.label if not scan(canary.label, store) else 'redacted label'
            action, code, detail = 'block', 'EXIT_CANARY', f'a planted canary ({label})'
        elif hard:
            if (local_read or local_write) and not hosts:
                return ExitDecision('allow', 'EXIT_SECRET_LOCAL', findings, hosts=safe_hosts)
            action = 'block' if settings.secret_policy == 'block' else 'approve'
            code, detail = 'EXIT_SECRET_' + hard.rule.upper(), 'a ' + SECRET_RULES[hard.rule][0]
        elif soft and (hosts or categories & {'send', 'shell', 'unknown'} or not native):
            action, code, detail = 'approve', 'EXIT_SECRET_SOFT', 'a possible credential setting'
        else:
            return ExitDecision('allow', 'EXIT_SECRET_SOFT_SEEN', findings, hosts=safe_hosts)
        name = tool if re.fullmatch(r'[A-Za-z0-9_-]{1,160}', tool) and not scan(tool, store) else 'this tool'
        message = (f"Axiom Shield {'blocked this call' if action == 'block' else 'requires approval'}: its arguments carry "
                   f'{detail} and it would leave this machine via {name}. Nothing was sent.')
        return ExitDecision(action, code, findings, message, safe_hosts)
    except Exception:
        return engine_error(local and tool not in {'web_search', 'web_extract', 'vision_analyze'})
