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
PATTERNS = {code: re.compile(pattern, re.ASCII | re.IGNORECASE) for code, pattern in PATTERNS.items()}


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


def scan(text):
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
    for code, pattern in PATTERNS.items():
        for match in pattern.finditer(stripped):
            start, end = positions[match.start()], positions[match.end() - 1] + 1
            found.append(Finding(code, excerpt(start, end), start))
    if len(text) > 2000:
        found.append(Finding("LONG_DESCRIPTION", excerpt(0, 56), 0, "info"))
    return sorted(found, key=lambda f: (f.index, f.code))


def definition_warnings(definition):
    def strings(obj):
        if isinstance(obj, str):
            yield obj
        elif isinstance(obj, (dict, list)):
            for value in obj.values() if isinstance(obj, dict) else obj:
                yield from strings(value)

    pairs = dict.fromkeys((f.code, f.excerpt) for text in
                          [definition["description"], *strings(definition["input_schema"])]
                          for f in scan(text))
    return [{"code": code, "excerpt": excerpt} for code, excerpt in pairs]
