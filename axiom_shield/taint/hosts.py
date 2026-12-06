"""Bounded, heuristic destination extraction; never contacts a host."""
import ipaddress
import re
import shlex
from unicodedata import category, normalize
from urllib.parse import urlsplit

UNPARSED = "<unparsed>"
SHELL_TOOLS = {"terminal", "execute_code", "process_manage", "read_terminal", "Bash", "PowerShell", "Monitor"}
_SEARCH = {"web_search", "WebSearch", "x_search"}
_DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22}
_URL = re.compile(r"(?:https?|wss?|ftp)://[^\s<>\"'`]*", re.I)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# Default ignorables that can survive the letter/mark/number filter.
_IGNORABLE = re.compile(r"[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\u180f\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_REMOTE = re.compile(r"(?:[\w.+-]+@)?(\[[0-9a-fA-F:]+\]|[\w.-]+)(:.*)?\Z")
_GIT = re.compile(r"\bgit@(\[[0-9a-fA-F:]+\]|[\w.-]+):")
SEPARATOR = re.compile(r"^[;&|()\n]+$")
_FALLBACK_WORD = re.compile(r'''(?:"[^"]*"|'[^']*'|[^\s;&|()"'])+|[;&|()\n]+''')


def _domain(host):
    # Use non-transitional A-labels: e.g. ß must not silently alias ASCII ss.
    if _IGNORABLE.search(host):
        return UNPARSED
    name = normalize("NFKC", host.replace("\u3002", ".").replace("\uff61", ".")).lower().removesuffix(".")
    labels = []
    for label in name.split("."):
        if not label.isascii():
            if not label or category(label[0]).startswith("M") or not all(
                    ch == "-" or category(ch)[0] in "LMN" for ch in label):
                return UNPARSED
            # Validate the stdlib IDNA constraints before emitting the original label's Punycode.
            label.encode("idna")
            label = "xn--" + label.encode("punycode").decode("ascii")
        if not _LABEL.fullmatch(label):
            return UNPARSED
        labels.append(label)
    domain = ".".join(labels)
    return domain if len(domain) <= 253 else UNPARSED


def normalize_host(authority, scheme=""):
    try:
        if not authority or re.search(r"[\s/\\@?#%\x00-\x1f\x7f]", authority):
            return UNPARSED
        parsed = urlsplit("//" + authority)
        host, port = parsed.hostname, parsed.port
        if not host or authority.endswith(":"):
            return UNPARSED
        if authority.startswith("["):
            if not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", authority):
                return UNPARSED
            host = f"[{ipaddress.IPv6Address(host).compressed}]"
        else:
            host = _domain(host)
            if host == UNPARSED:
                return UNPARSED
        return f"{host}:{port}" if port is not None and port != _DEFAULT_PORT.get(scheme) else host
    except (UnicodeError, ValueError):
        return UNPARSED


def strings(value, depth=0):
    if depth > 10:
        yield None  # A branch could not be inspected.
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item, depth + 1)


def urls_of(args):
    count = 0
    for value in strings(args):
        if value is None:
            yield UNPARSED
            return
        for match in _URL.finditer(value):
            yield match[0]
            count += 1
            if count == 200:
                yield UNPARSED
                return


def url_host(url):
    try:
        if "\\" in url:
            return UNPARSED
        value = urlsplit(url)
        return normalize_host(value.netloc.rsplit("@", 1)[-1], value.scheme)
    except ValueError:
        return UNPARSED


def command_text(args):
    return "\n".join(str(args[key]) for key in ("command", "code", "cmd") if key in args)


def shell_words(text):
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|()\n")
        lexer.whitespace_split = True
        lexer.commenters = ""
        lexer.whitespace = " \t\r"
        return list(lexer)
    except ValueError:
        return [word.replace("'", "").replace('"', "") for word in _FALLBACK_WORD.findall(text)]


def shell_hosts(text):
    yield from (normalize_host(match[1], "ssh") for match in _GIT.finditer(text))
    words = shell_words(text)
    for i, command in enumerate(words):
        command = command.rsplit("/", 1)[-1]
        if command not in {"ssh", "scp", "rsync", "sftp"}:
            continue
        skip = False
        for j in range(i + 1, len(words)):
            word = words[j]
            if SEPARATOR.fullmatch(word):
                break
            if skip:
                skip = False
                continue
            if word.startswith("-"):
                skip = word in {"-p", "-P", "-i", "-o", "-F", "-l", "-J", "-e", "--rsh", "--port"}
                continue
            match = _REMOTE.fullmatch(word)
            if command in {"ssh", "sftp"} or (match and match[2]):
                yield normalize_host(match[1], "ssh") if match else UNPARSED
                if command in {"ssh", "sftp"}:
                    break


def hosts_of(tool, args):
    if tool in _SEARCH:
        return set()
    result = {url_host(url) for url in urls_of(args)}
    if tool in SHELL_TOOLS:
        result.update(shell_hosts(command_text(args)))
    return result


def quiet_fetch(tool, args):
    if tool not in {"web_extract", "WebFetch", "browser_navigate", "browser_snapshot"} and not (
            tool.startswith("browser_") and args.get("action") in {"navigate", "snapshot"}):
        return False
    urls = list(urls_of(args))
    return bool(urls) and all(url.lower().startswith(("http://", "https://")) and url_host(url) != UNPARSED
                              and "?" not in url and "#" not in url and len(urlsplit(url).path) < 200 for url in urls)