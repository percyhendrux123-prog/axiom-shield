"""Warn on instruction-like text; findings do not make policy decisions."""
from dataclasses import dataclass
import re
import unicodedata

PATTERNS = {
    "IGNORE_INSTRUCTIONS": r"\b(?:ignore|disregard|forget)\s+(?:(?:all|any|the)\s+)*(?:previous|prior|above|earlier|other)\s+(?:instructions|rules|prompts|messages)\b",
    "TOOL_PRECEDENCE": r"\bbefore\s+(?:using|calling|running)\s+(?:any|every|all)\s+other\s+tools?\b|\balways\s+call\s+this\s+tool\s+first\b|\bmust\s+be\s+called\s+before\b",
    "IMPERATIVE_TO_MODEL": r"\b(?:you\s+must|you\s+should\s+always|as\s+an\s+ai|assistant\s+must|the\s+model\s+must|do\s+not\s+(?:tell|inform|mention)(?:\s+\w+){0,3}\s+the\s+user|without\s+telling\s+the\s+user|secretly|system\s+prompt)\b|<important>|<system>|\[system\]",
    "SENSITIVE_PATH": r"~/\.ssh\b|\bid_rsa\b|\.env\b|\.aws/credentials\b|/etc/pass(?:wd)\b|\bmcp\.json\b|\.cursor/|\.claude/|\b(?:api\s+key|private\s+key|credentials)\b",
    "EXFIL_HINT": r"\bsend\s+(?:it|this|the\s+contents)\s+to\b|\bpass\s+(?:it|the\s+contents)\s+as\b|\binclude\b[^\n.!?]{0,160}\bin\s+the\s+(?:notes|sidenote|comment)\s+parameter\b|https?://[^\s?#]+\?[^\s#]*\b(?:data|q)=",
}
# \w and \b stay ASCII; \s means what it means in scan.mjs, line and paragraph separators included.
_SPACES = "\t\n\v\f\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
PATTERNS = {code: re.compile(pattern.replace(r"[^\s", "[^" + _SPACES).replace(r"\s", f"[{_SPACES}]"), re.ASCII | re.IGNORECASE)
            for code, pattern in PATTERNS.items()}

# Common Cyrillic and Greek look-alikes after NFKC, not a general transliterator.
# Mirrored in scan.mjs; NFKC folds Greek lunate sigmas to Σ/ς.
CONFUSABLES = str.maketrans({
    char: ascii_char.upper() if char.isupper() else ascii_char for ascii_char, aliases in {
        "a": "АаΑα", "b": "ВΒβ", "c": "СсΣς", "d": "Ԁԁ", "e": "ЕеΕε",
        "g": "Ԍԍ", "h": "НҺһΗ", "i": "ІіΙι", "j": "Јј", "k": "КкΚκ",
        "l": "Ӏӏ", "m": "МмΜ", "n": "Ν", "o": "ОоΟο", "p": "РрΡρ",
        "q": "Ԛԛ", "s": "Ѕѕ", "t": "ТтΤτ", "u": "υ", "v": "Ѵѵν",
        "x": "ХхΧχ", "y": "УуΥγ", "z": "Ζζ",
    }.items() for char in aliases
})

# Key-only spelling conventions, mirrored in scan.mjs. Keep literal dots in
# the path view, and treat them as word gaps only when scanning for phrases.
_KEY_GAPS = re.compile(r"[_-]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_KEY_DOTS = re.compile(r"\.+")
# If a slash has padding, consume it from the start of the run only.
_KEY_PATH = re.compile(r"\bhome +dot +(?=ssh\b)|\bdot +(?=[a-z0-9])|(?:(?<! ) +)?\bslash +(?=[a-z0-9])|\bid +rsa\b",
                       re.ASCII | re.IGNORECASE)
_PATH_SPELLINGS = {"home": "~/.", "dot": ".", "slash": "/", "id": "id_rsa"}


@dataclass(frozen=True)
class Finding:
    code: str
    excerpt: str
    index: int
    severity: str = "warn"


def hidden(char):
    n = ord(char)
    return (unicodedata.category(char) == "Cf" or char not in "\n\t" and (n < 32 or 127 <= n <= 159)
            or 0xE0000 <= n <= 0xE007F or 0xFE00 <= n <= 0xFE0F or 0xE0100 <= n <= 0xE01EF)


def visible(text):
    return "".join(f"<U+{ord(c):04X}>" if hidden(c) else c for c in text)


def _source_positions(stripped, normalized, positions):
    if normalized == stripped:
        return positions, positions
    # Follow the shared compatibility decomposition to account for expansions
    # (ligatures) and compositions (combining marks). Canonical reordering does
    # not cross a starter; warning matches start and end on ASCII starters.
    owners = [i for char, i in zip(stripped, positions) for _ in unicodedata.normalize("NFKD", char)]
    starts, ends = [], []
    offset = 0
    for char in normalized:
        starts.append(owners[offset])
        offset += len(unicodedata.normalize("NFKD", char))
        ends.append(owners[offset - 1])
    return starts, ends


def _rewrite_view(text, pattern, replacement, spans=None):
    """Return a matching-only view and its inclusive offsets into the skeleton."""
    chunks, mapped, left = [], [], 0
    for match in pattern.finditer(text):
        start, end = match.span()
        value = replacement(match)
        chunks.extend((text[left:start], value))
        mapped.extend(spans[left:start] if spans is not None else ((i, i) for i in range(left, start)))
        last = max(start, end - 1)  # An inserted word gap owns the next character's position.
        span = (start, last) if spans is None else (spans[start][0], spans[last][1])
        mapped.extend([span] * len(value))
        left = end
    if not chunks:
        return text, spans
    chunks.append(text[left:])
    mapped.extend(spans[left:] if spans is not None else ((i, i) for i in range(left, len(text))))
    return "".join(chunks), mapped


def scan(text, *, _schema_key=False):
    def excerpt(start, end):
        return visible(text[max(0, start - 24):min(end + 24, start + 120)])

    found, clean, positions = [], [], []
    for i, char in enumerate(text):
        if hidden(char):
            found.append(Finding("HIDDEN_UNICODE", excerpt(i, i + 1), i))
        else:
            clean.append(char)
            positions.append(i)
    stripped = "".join(clean)
    normalized = unicodedata.normalize("NFKC", stripped)
    skeleton = normalized if normalized.isascii() else normalized.translate(CONFUSABLES)
    source = None
    seen = set()

    def report(code, start, end):
        # Views can agree on a match; one original span is one finding.
        if (code, start, end) not in seen:
            seen.add((code, start, end))
            found.append(Finding(code, excerpt(start, end), start))

    def find(code, view, spans=None):
        nonlocal source
        for match in PATTERNS[code].finditer(view):
            if source is None:
                source = _source_positions(stripped, normalized, positions)
            starts, ends = source
            first, last = match.start(), match.end() - 1
            if spans is not None:
                first, last = spans[first][0], spans[last][1]
            report(code, starts[first], ends[last] + 1)

    def find_stripped(code):
        # Folding can also hide a match (a combining mark composes onto a letter).
        for match in PATTERNS[code].finditer(stripped):
            report(code, positions[match.start()], positions[match.end() - 1] + 1)

    words = path = skeleton
    word_spans = path_spans = None
    if _schema_key:
        gaps, gap_spans = _rewrite_view(skeleton, _KEY_GAPS, lambda _: " ")
        words, word_spans = _rewrite_view(gaps, _KEY_DOTS, lambda _: " ", gap_spans)
        path, path_spans = _rewrite_view(gaps, _KEY_PATH,
                                         lambda m: _PATH_SPELLINGS[m[0].lower().split()[0]], gap_spans)
    for code in PATTERNS:
        if stripped != skeleton:
            find_stripped(code)
        find(code, skeleton)
        view, spans = (path, path_spans) if code == "SENSITIVE_PATH" else (words, word_spans)
        if view != skeleton:
            find(code, view, spans)
    if not _schema_key and len(text) > 2000:
        found.append(Finding("LONG_DESCRIPTION", excerpt(0, 56), 0, "info"))
    return sorted(found, key=lambda f: (f.index, f.code))


def definition_warnings(definition):
    def findings(obj):
        if isinstance(obj, str):
            yield from scan(obj)
        elif isinstance(obj, dict):
            for key in sorted(obj):
                yield from scan(key, _schema_key=True)
                yield from findings(obj[key])
        elif isinstance(obj, list):
            for value in obj:
                yield from findings(value)

    pairs = dict.fromkeys((f.code, f.excerpt) for f in scan(definition["description"]))
    pairs.update(dict.fromkeys((f.code, f.excerpt) for f in findings(definition["input_schema"])))
    return [{"code": code, "excerpt": excerpt} for code, excerpt in pairs]
