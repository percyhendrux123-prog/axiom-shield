"""Bounded, heuristic destination extraction; never contacts a host."""
import ipaddress
import re
import shlex
from unicodedata import category, normalize
from urllib.parse import urlsplit

UNPARSED = "<unparsed>"
SHELL_TOOLS = {"terminal", "execute_code", "process_manage", "read_terminal", "Bash", "PowerShell", "Monitor"}
_SEARCH = {"web_search", "WebSearch", "x_search"}
# Tools whose job is to load an address, whichever server offers them (`mcp__fetch__fetch`, `open_url`).
_FETCH = re.compile(r"(?:fetch|curl|wget|web_?(?:fetch|extract|crawl)|http_get|(?:.*_)?(?:fetch|open|get|visit|browse|crawl|scrape|"
                    r"extract|load|navigate|goto)_?(?:url|web_?page|web_?site|page|site)s?|browser_(?:navigate|open|goto))\Z", re.I)
_MEDIA = {"vision_analyze", "video_analyze", "drive_preview", "desktop_preview"}
# Fields that hold an address, and fields of the media tools that hold an address or a local file.
_URL_KEYS = {"url", "urls", "uri", "href", "link", "links", "image_url", "video_url"}
_FILE_KEYS = {"target", "path"}
# Prose fields, mirrored in taint.mjs: explicit URLs still count, bare words never do.
_FREE_TEXT_KEYS = {"prompt", "question", "query", "q", "text", "message", "messages", "content", "instructions",
                   "instruction", "description", "title", "caption", "body", "task", "goal", "notes", "comment",
                   "summary", "context", "system", "system_prompt", "reason"}
_DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22}
_URL = re.compile(r"(?:https?|wss?|ftp)://[^\s<>\"'`]*", re.I)
_HTTP = re.compile(r"https?://", re.I)
_SCHEME_LIKE = re.compile(r"(?:https?|wss?|ftp)(?::|//)|[a-z][a-z0-9+.-]*://", re.I | re.ASCII)
_AMBIGUOUS_AUTHORITY = re.compile(r"[/\\]{2}|\[[^\s]*:")
_TLD = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]+")
_NUMBER = r"(?:0x[0-9a-f]+|[0-9]+)"
_NUMBER_HOST = re.compile(rf"{_NUMBER}(?:\.{_NUMBER}){{0,3}}\.?(?::[0-9]+)?", re.I)
_FOUR_NUMBERS = re.compile(rf"{_NUMBER}(?:\.{_NUMBER}){{3}}\.?(?::[0-9]+)?", re.I)
# File endings that are not top-level domains, and ones that are both.
_NOT_TLDS = set("png jpg jpeg gif webp bmp tif tiff heic avif svg pdf mp4 webm avi mkv mp3 wav flac html htm txt csv tsv json "
                "jsonl xml yaml yml toml js mjs jsx tsx css docx xlsx pptx".split())
_FILE_ENDINGS = _NOT_TLDS | set("md mov zip py sh rs pl ps ts app doc".split())
_UNSAFE_URL = re.compile(r"[\s<>\"'`\\\x00-\x1f\x7f]")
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


def _role(tool, key):
    """How a bare name in this field is read: "url" (an address, so a broken one is held), "soft" (only
    if it is a valid host), "file" (the same, unless it reads as a file name), or None (never)."""
    key = str(key).lower()
    if tool in SHELL_TOOLS or key in _FREE_TEXT_KEYS:
        return None
    leaf = tool.split("__")[-1]
    fetches = bool(_FETCH.match(leaf))
    if key in _URL_KEYS:
        return "url" if fetches or leaf in _MEDIA or leaf == "computer_use" or leaf.startswith("browser_") else "soft"
    if fetches:
        return "soft"
    return "file" if leaf in _MEDIA and key in _FILE_KEYS else None


def _strings(value, depth=0, target=None, tool=""):
    """Yield (string, role) pairs."""
    if depth > 10:
        yield None, target  # A branch could not be inspected.
        return
    if isinstance(value, str):
        yield value, target
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(item, depth + 1, _role(tool, key), tool)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item, depth + 1, target, tool)


def _valid_a_label(label):
    if not label.startswith("xn--"):
        return True
    try:
        decoded = label[4:].encode("ascii").decode("punycode")
        return (not decoded.isascii() and not (decoded.startswith("-") or decoded.endswith("-")
                or decoded[2:4] == "--") and _domain(decoded) == label)
    except UnicodeError:
        return False


def _implicit_url(value, role):
    """Infer only whole destinations; never mine bare hosts from prose."""
    text = value.strip()
    strict = role == "url"
    if _URL.match(text):
        return UNPARSED if strict and (text != value or not _URL.fullmatch(text)) else None
    if _AMBIGUOUS_AUTHORITY.match(text) or _SCHEME_LIKE.match(text):
        return UNPARSED
    if text.startswith(("/", "./", "../", "~")):
        return None
    authority = re.split(r"[/\\?#]", text, maxsplit=1)[0]
    if (_NUMBER_HOST if strict else _FOUR_NUMBERS).fullmatch(authority) or strict and "%" in authority:
        return UNPARSED  # A browser reads 2130706433 and 0x7f.1 as addresses, and %2e as a dot.
    dotted = re.sub(r"[\u3002\uff0e\uff61]", ".", authority)
    if "." not in dotted or dotted in {".", ".."} or (not strict and re.search(r"\s", authority)):
        return None
    last = dotted.rstrip(".").rsplit(".", 1)[-1].lower()
    if text == authority and (last in _NOT_TLDS or role == "file" and last in _FILE_ENDINGS):
        return None  # `photo.png` cannot be a public host; `notes.md` in a path field is a file.
    broken = UNPARSED if strict or "@" in authority and (":" in authority or text != authority) else None
    if text != value or _UNSAFE_URL.search(text):
        return broken
    host = normalize_host(authority, "https")
    labels = host.split(":", 1)[0].split(".")
    if host != UNPARSED and len(labels) < 2:
        return None  # e.g. "Summarize." is a word with a full stop, not a hostname.
    if not _TLD.fullmatch(labels[-1]) or not all(map(_valid_a_label, labels)):
        return broken
    return "https://" + text


def has_http_target(tool, args):
    return any(role and value is not None and (
        _HTTP.match(value) or _implicit_url(value, role) not in (None, UNPARSED))
        for value, role in _strings(args, target="url" if isinstance(args, str) else None, tool=tool))


def urls_of(tool, args):
    count = 0
    for value, role in _strings(args, target=_role(tool, "url") if isinstance(args, str) else None, tool=tool):
        if value is None:
            yield UNPARSED
            return
        implicit = _implicit_url(value, role) if role else None
        for url in ([implicit] if implicit is not None else []) + [match[0] for match in _URL.finditer(value)]:
            yield url
            count += 1
            if count == 200:
                yield UNPARSED
                return


def url_host(url):
    try:
        if re.search(r"[\\\x00-\x1f\x7f]", url):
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
    result = {url_host(url) for url in urls_of(tool, args)}
    if tool in SHELL_TOOLS:
        result.update(shell_hosts(command_text(args)))
    return result


def quiet_fetch(tool, args):
    if tool not in {"web_extract", "WebFetch", "browser_navigate", "browser_snapshot"} and not (
            tool.startswith("browser_") and isinstance(args, dict) and args.get("action") in {"navigate", "snapshot"}):
        return False
    urls = list(urls_of(tool, args))
    return bool(urls) and all(url.lower().startswith(("http://", "https://")) and url_host(url) != UNPARSED
                              and "?" not in url and "#" not in url and len(urlsplit(url).path) < 200 for url in urls)