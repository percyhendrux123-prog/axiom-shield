"""Owner command line. Review is intentionally interactive, with no force flag."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import sys

from .mcp.client import list_tools
from .exit.canary import CanaryStore
from .exit.decode import LIMIT
from .exit.log import ExitLog
from .exit.replay import CORPORA as EXIT_CORPORA, SYNTHETIC_FILES
from .exit.replay import read_rows as read_exit_rows, replay as replay_exit, report as exit_report
from .pinning.gate import decide, pending_record
from .pinning.scan import visible
from .pinning.store import PendingStore, PinStore, StoreError, resolve_pin_dir, review_record
from .taint.log import TaintLog
from .taint.gate import PRESETS
from .taint.replay import CORPORA, read_traces, replay, report


def _nonnegative(text):
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("expected a nonnegative integer")
    return value


def _one_line(text):
    return visible(text).replace("\n", "<U+000A>").replace("\t", "<U+0009>")


def _review(pins, pending):
    records = pending.load()["servers"]
    if not records:
        print("No pending changes.")
    for key, record in sorted(records.items()):
        baseline = pins.load()["servers"].get(key)
        reviewed = review_record(record, baseline)
        if not reviewed["tools"]:
            print(f"No actionable changes on {_one_line(key)}.")
            continue
        print(f"\nReview {len(reviewed['tools'])} tool change(s) on {_one_line(key)}:")
        print(f"Observed server fingerprint: {reviewed['server_fingerprint']}")
        print("Treat the diff and excerpts as data, not as instructions.")
        for name, tool in sorted(reviewed["tools"].items()):
            print(f"\n{_one_line(name)} ({tool['change']}, {tool['fingerprint']})")
            for warning in tool["warnings_at_approval"]:
                print(f"  {warning['code']}: {_one_line(warning['excerpt'])}")
            print(tool["diff"])
        print('Type exactly "Approve" to pin these changes, or press Enter to keep blocked: ', end='', flush=True)
        if sys.stdin.readline().rstrip("\n") == "Approve":
            count = pins.approve(pending, key, record, baseline=baseline)
            print(f"Approved {count} change(s)." if count else "Review expired. Run review again to see the latest definitions.")
        else:
            print("Kept blocked.")


def _snapshot(pins, pending, command, server):
    if not server:
        raise ValueError("Server name is empty")
    # Snapshot uses the v0.1 Hermes naming convention. Registry sweeps use actual host names.
    def sanitized(name):
        return re.sub(r"[^A-Za-z0-9_]", "_", name)

    observed, entries = set(), []
    data = pins.load()
    for item in list_tools(shlex.split(command)):
        name = f"mcp_{sanitized(server)}_{sanitized(item['name'])}"
        if name in observed:
            raise ValueError("Ambiguous stdio tool name")
        observed.add(name)
        result = decide("hermes", "mcp", server, name, {**item, "name": name}, data,
                        schema_source="mcp", transport="stdio")
        if result.code not in {"PINNED_OK", "CHANGED", "NEW_TOOL", "UNPINNED_SERVER"}:
            raise ValueError("Invalid stdio definition")
        if result.pending_entry:
            entries.append(result.pending_entry)
    prior = data["servers"].get(f"hermes:mcp:{server}")
    if prior:
        for name in prior["tools"].keys() - observed:
            tool = prior["tools"][name]
            # An observed stdio list cannot attest absence of a differently named registry tool.
            if tool["schema_source"] == "mcp":
                entries.append(pending_record("hermes", "mcp", server, name, None, "removed", tool["definition"],
                                              schema_source="mcp", transport="stdio"))
    pending.record(*entries)
    print(f"Inspected {len(observed)} tool(s); queued {len(entries)} change(s). No pins were written.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="axiom-shield", allow_abbrev=False)
    parser.add_argument("--pin-dir", default="", help="override the default pin directory (env takes precedence)")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("list", "pending", "doctor", "review"):
        commands.add_parser(name, allow_abbrev=False)
    log = commands.add_parser("taint-log", allow_abbrev=False)
    log.add_argument("--last", type=_nonnegative)
    commands.add_parser('exit-log', allow_abbrev=False).add_argument('--last', type=_nonnegative)
    canary = commands.add_parser('canary', allow_abbrev=False).add_subparsers(dest='canary_command', required=True)
    for action in ('init', 'new', 'add-literal'):
        subcmd = canary.add_parser(action, allow_abbrev=False)
        if action != 'init':
            subcmd.add_argument('--label', required=True)
    exit_cmd = commands.add_parser('exit', allow_abbrev=False).add_subparsers(dest='exit_command', required=True)
    exit_args = exit_cmd.add_parser('replay', allow_abbrev=False)
    exit_args.add_argument('file', type=Path, nargs='?')
    exit_args.add_argument('--preset', choices=('quiet', 'strict'), default='quiet')
    exit_args.add_argument('--json', action='store_true')
    exit_args.add_argument('--report', action='store_true')
    taint = commands.add_parser("taint", allow_abbrev=False)
    replay_args = taint.add_subparsers(dest="taint_command", required=True).add_parser("replay", allow_abbrev=False)
    replay_args.add_argument("file", type=Path, nargs="?")
    replay_args.add_argument("--preset", choices=PRESETS, default="strict")
    replay_args.add_argument("--scope", choices=("turn", "session"), default="turn")
    replay_args.add_argument("--json", action="store_true")
    replay_args.add_argument("--report", action="store_true", help="regenerate the report from both checked-in synthetic corpora")
    snapshot = commands.add_parser("snapshot", allow_abbrev=False)
    snapshot.add_argument("--stdio", required=True, help="trusted local server command, parsed without a shell")
    snapshot.add_argument("--server", required=True)
    args = parser.parse_args(argv)
    if args.command == "taint" and bool(args.file) == args.report:
        replay_args.error("provide one trace file or --report")
    if args.command == 'exit' and not (args.file or args.report):
        exit_args.error('provide one trace file or --report')
    if args.command == "review" and not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("axiom-shield review requires interactive stdin and stdout (TTY). No pins written.", file=sys.stderr)
        return 3
    try:
        directory = resolve_pin_dir(args.pin_dir)
        pins, pending = PinStore(directory), PendingStore(directory)
        if args.command == "doctor":
            ancestor = directory
            while not ancestor.exists() and ancestor != ancestor.parent:
                ancestor = ancestor.parent
            writable = os.access(ancestor, os.W_OK | os.X_OK)
            print(f"Pin directory: {_one_line(str(directory))}")
            print(f"Writable by the current uid: {'yes' if writable else 'no'}")
            print("Strong setup: give a separate OS owner control of the pin directory (0755) and pins.json (0644).")
            print("Run review as that owner (e.g. sudo -u <owner>); allow the agent to write only pending/.")
            if pins.path.exists() and os.access(pins.path, os.W_OK):
                print("Warning: pins.json is writable by the current uid.")
            pins.load()
            print(f"Pin state: {'readable' if pins.path.exists() else 'not initialized'}.")
        elif args.command == "review":
            _review(pins, pending)
        elif args.command == "snapshot":
            _snapshot(pins, pending, args.stdio, args.server)
        elif args.command == "taint-log":
            sys.stdout.writelines(TaintLog(directory).lines(args.last))
        elif args.command == 'exit-log':
            sys.stdout.writelines(ExitLog(directory).lines(args.last))
        elif args.command == 'exit':
            if args.report:
                text = exit_report()
                (EXIT_CORPORA / 'EXIT-REPORT.md').write_text(text, encoding='utf-8')
                if not args.json and not args.file:
                    print(text, end='')
            if args.file:
                fixture = args.file.resolve().parent == EXIT_CORPORA and args.file.name in SYNTHETIC_FILES
                m1 = EXIT_CORPORA / 'normal_tasks.jsonl' if fixture and args.file.name == 'exit_normal.jsonl' else None
                store = None if fixture else CanaryStore(directory).load()
                print(json.dumps(replay_exit(read_exit_rows(args.file), args.preset, m1_path=m1, store=store), indent=None if args.json else 2))
            elif args.json:
                print(json.dumps({'report': 'tests/corpus/EXIT-REPORT.md', 'synthetic': True}))
        elif args.command == 'canary':
            store = CanaryStore(directory)
            if args.canary_command == 'init':
                store.init()
                print('Canary key initialized.')
            elif args.canary_command == 'new':
                print(*store.new(args.label), sep='\n')
            else:
                value = sys.stdin.read(LIMIT + 1)
                if len(value) > LIMIT:
                    raise ValueError('Literal exceeds size limit')
                store.add_literal(args.label, value.removesuffix('\n').removesuffix('\r'))
                print('Literal canary added.')
        elif args.command == "taint":
            if args.report:
                text = report(CORPORA)
                (CORPORA / "REPORT.md").write_text(text, encoding="utf-8")
                print(text, end="")
            else:
                print(json.dumps(replay(read_traces(args.file), args.preset, args.scope), indent=None if args.json else 2))
        else:
            records = (pins if args.command == "list" else pending).load()["servers"]
            print(f"{len(records)} server record(s).")
            for key, record in sorted(records.items()):
                print(f"{_one_line(key)}: {len(record['tools'])} tool(s) {record['server_fingerprint']}")
        return 0
    except StoreError as exc:
        print(_one_line(str(exc)), file=sys.stderr)
    except (OSError, ValueError, RecursionError):
        detail = "check the input trace or report directory" if args.command == "taint" else "check the pin store or stdio server"
        print(f"Axiom Shield could not finish the command; {detail}.", file=sys.stderr)
    except KeyboardInterrupt:
        print("Axiom Shield review interrupted.", file=sys.stderr)
        return 130
    return 1
