"""Bounded, heuristic destination extraction; never contacts a host."""
import ipaddress
import re
import shlex
from itertools import chain
from unicodedata import category, normalize
from urllib.parse import urlsplit

UNPARSED = "<unparsed>"
# Exactly what JavaScript's \s and trim() take as blank, so that both engines cut text at the same places.
SPACES = ("\t\n\v\f\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
          "\u2028\u2029\u202f\u205f\u3000\ufeff")
_SPACE = re.compile(f"[{SPACES}]")
_LABEL_PORT = re.compile(r"(?![0-9]+:)[^\x00-\x2c./:-@\[-`{-\x7f]{1,63}:[0-9]{2,5}")  # any alphabet; not 10:30
_OTHER_SCHEME = re.compile(r"[a-z][a-z0-9+-]*:(?![0-9])", re.I | re.ASCII)
SHELL_TOOLS = {"terminal", "execute_code", "process_manage", "read_terminal", "Bash", "PowerShell", "Monitor"}
_SEARCH = {"web_search", "WebSearch", "x_search"}
# Tools whose job is to load an address, whichever server offers them (`mcp__fetch__fetch`, `open_url`).
_FETCH = re.compile(r"(?:fetch|curl|wget|web_?(?:fetch|extract|crawl)|http_get|(?:.*_)?(?:fetch|open|get|visit|browse|crawl|scrape|"
                    r"extract|load|navigate|goto)_?(?:url|web_?page|web_?site|page|site)s?|browser_(?:navigate|open|goto))\Z", re.I)
_PREVIEW = {"drive_preview", "desktop_preview"}  # these add https:// to a bare address
_LOOK = {"vision_analyze", "video_analyze"}  # these read a bare name as a local file
# Fields that hold an address in any tool, more names for one in a tool that loads addresses, names that
# may hold one there, and fields that hold an address or a local file.
_URL_KEYS = {"url", "urls", "uri", "href", "link", "links", "image_url", "video_url"}
_ADDRESS_KEY = re.compile(r"(?:.*(?:url|uri|href)|(?:.*[_-])?(?:link|address(?:es)?|host|hostname|domain|site|website|webpage|endpoint))s?")
_MAYBE_KEY = re.compile(r"(?:.*[_-])?(?:target|page|resource|location|source|src|input|item|value|destination|server)s?")
_FILE_KEYS = {"target", "path"}
# What is under these says something about the request, not where it goes.
_ABOUT_KEYS = {"headers", "header", "http_headers", "extra_headers", "cookies", "metadata", "meta"}
# Prose fields, mirrored in taint.mjs: explicit URLs still count, bare words never do.
_FREE_TEXT_KEYS = {"prompt", "question", "query", "q", "text", "message", "messages", "content", "instructions",
                   "instruction", "description", "title", "caption", "body", "task", "goal", "notes", "comment",
                   "summary", "context", "system", "system_prompt", "reason"}
_DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21, "ssh": 22}
_URL = re.compile(rf"(?:https?|wss?|ftp)://[^{SPACES}<>\"'`]*", re.I)
_HTTP = re.compile(r"https?://", re.I)
_SCHEME_LIKE = re.compile(r"(?:https?|wss?|ftp)(?::|//)|[a-z][a-z0-9+.-]*://", re.I | re.ASCII)
_AMBIGUOUS_AUTHORITY = re.compile(rf"[/\\]{{2}}|\[[^{SPACES}]*:")
_TLD = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]+")
_NUMBER = r"(?:0x[0-9a-f]+|[0-9]+)"
_NUMBER_HOST = re.compile(rf"{_NUMBER}(?:\.{_NUMBER}){{0,3}}\.?(?::[0-9]+)?", re.I)
_FOUR_NUMBERS = re.compile(rf"{_NUMBER}(?:\.{_NUMBER}){{3}}\.?(?::[0-9]+)?", re.I)
# File endings that are not top-level domains, and ones that are both.
_NOT_TLDS = set("png jpg jpeg gif webp bmp tif tiff heic avif svg pdf mp4 webm avi mkv mp3 wav flac html htm txt csv tsv json "
                "jsonl xml yaml yml toml js mjs jsx tsx css docx xlsx pptx".split())
_FILE_ENDINGS = _NOT_TLDS | set("md mov zip py sh rs pl ps ts app doc".split())
_UNSAFE_URL = re.compile(rf"[{SPACES}<>\"'`\\\x00-\x1f\x7f]")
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
        if not authority or re.search(rf"[{SPACES}/\\@?#%\x00-\x1f\x7f]", authority):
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


def _role(tool, key, parent=None):
    """How a bare name in this field is read: "url" (an address, so a broken one is held), "soft" (only
    if it is a valid host), "file" (the same, unless it reads as a file name), "look" (only with a path
    behind it), None (never) or "about" (never, nor anything inside it)."""
    key = str(key).lower()
    if parent == "about" or key in _ABOUT_KEYS:
        return "about"
    if tool in SHELL_TOOLS or key in _FREE_TEXT_KEYS:
        return None
    leaf = tool.split("__")[-1]
    if leaf in _LOOK:
        return "look" if key in _URL_KEYS or key in _FILE_KEYS else parent
    fetches = bool(_FETCH.match(leaf))
    if key in _URL_KEYS:
        return "url" if fetches or leaf in _PREVIEW or leaf == "computer_use" or leaf.startswith("browser_") else "soft"
    if fetches and _ADDRESS_KEY.fullmatch(key):
        return "url"
    if fetches and _MAYBE_KEY.fullmatch(key):
        return "soft"
    return "file" if leaf in _PREVIEW and key in _FILE_KEYS else parent


def _strings(value, depth=0, target=None, tool=""):
    """Yield (string, role) pairs."""
    if depth > 10:
        yield None, target  # A branch could not be inspected.
        return
    if isinstance(value, str):
        yield value, target
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(item, depth + 1, _role(tool, key, target), tool)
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


def _one_label(value, text, authority):
    """An address field that names one label, such as localhost:8080/docs."""
    if not authority or _OTHER_SCHEME.match(text) or _SPACE.search(authority):
        return None  # about:blank and data: name no host, and "#top" stays on the page
    if text != value or text == authority and ":" not in text and text.lower() != "localhost":
        return UNPARSED  # One bare word: it could be a machine on the local network, or no address at all.
    return UNPARSED if normalize_host(authority, "https") == UNPARSED or _UNSAFE_URL.search(text) else "https://" + text


def _implicit_url(value, role):
    """Infer only whole destinations; never mine bare hosts from prose."""
    if role == "about":
        return None
    text = value.strip(SPACES)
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
    if "." not in dotted:
        # In a field that only may hold an address, a port says that one label is a machine: localhost:8080.
        if strict:
            return _one_label(value, text, authority)
        machine = role == "soft" and _LABEL_PORT.fullmatch(authority) and normalize_host(authority, "https") != UNPARSED
        return _one_label(value, text, authority) if machine else None
    if dotted in {".", ".."} or (not strict and _SPACE.search(authority)):
        return None
    if role == "look" and text == authority:
        return None  # `family.jxl`: without https:// these tools open a file
    last = dotted.rstrip(".").rsplit(".", 1)[-1].lower()
    if text == authority and (last in _NOT_TLDS or role == "file" and last in _FILE_ENDINGS):
        return None  # `photo.png` cannot be a public host; `notes.md` in a path field is a file.
    broken = UNPARSED if strict or "@" in authority and (":" in authority or text != authority) else None
    if text != value or _UNSAFE_URL.search(text):
        return broken
    host = normalize_host(authority, "https")
    labels = host.split(":", 1)[0].split(".")
    if host != UNPARSED and len(labels) < 2:
        # "Summarize." is a word with a full stop, not a hostname; "localhost./x" is one.
        return "https://" + text if strict and (text != authority or ":" in authority) else None
    if not _TLD.fullmatch(labels[-1]) or not all(map(_valid_a_label, labels)):
        return broken
    return "https://" + text


def has_http_target(tool, args):
    return any(role not in (None, "about") and value is not None and (
        _HTTP.match(value) or _implicit_url(value, role) not in (None, UNPARSED))
        for value, role in _strings(args, target="url" if isinstance(args, str) else None, tool=tool))


def urls_of(tool, args):
    count = 0
    for value, role in _strings(args, target=_role(tool, "url") if isinstance(args, str) else None, tool=tool):
        if value is None:
            yield UNPARSED
            return
        implicit = _implicit_url(value, role) if role else None
        for url in chain([implicit] if implicit is not None else [], (match[0] for match in _URL.finditer(value))):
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