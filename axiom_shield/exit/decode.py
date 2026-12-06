"""Bounded text projections, retaining source spans for safe replacement."""
import base64
import binascii
from dataclasses import dataclass
import json
import re
from unicodedata import category, normalize

LIMIT = 2**20
MAX_VIEWS = 64
B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
URL_PATH = re.compile(r"(?:[a-z]+:)?//[^/\s<>\"'?#]+/([^\s<>\"'?#)]+)", re.I | re.ASCII)
HEX = re.compile(r"[a-fA-F0-9]{24,}")
PERCENT = re.compile(r"(?:%[0-9a-fA-F]{2})+")


class ScanError(ValueError):
    pass


@dataclass(frozen=True)
class View:
    name: str
    text: str
    offsets: tuple | None = None
    whole: tuple | None = None

    def span(self, start, end):
        if self.whole is not None:
            return self.whole
        if self.offsets is None:
            return start, end
        return self.offsets[start][0], self.offsets[end - 1][1]

    def project(self, name, keep):
        parts, offsets = [], []
        for index, point in enumerate(self.text):
            for char in point.lower():
                if keep(char):
                    parts.append(char)
                    if self.whole is None:
                        offsets.append(self.span(index, index + 1))
        return View(name, ''.join(parts), tuple(offsets) if self.whole is None else None, self.whole)


@dataclass(frozen=True)
class Finding:
    kind: str
    view: str
    start: int
    end: int
    rule: str = ''
    label: str = ''

    def metadata(self):
        return {'kind': self.kind, 'view': self.view, **({'rule': self.rule} if self.rule else {}),
                **({'label': self.label} if self.label else {})}


def normalized(text):
    return ''.join(c for c in normalize('NFKC', text) if category(c) != 'Cf')


def fragments(view, name, edits):
    if not edits:
        return view
    parts, offsets, cursor = [], [], 0
    for start, end, value in edits + [(len(view.text), len(view.text), '')]:
        parts.append(view.text[cursor:start])
        parts.append(value)
        if view.whole is None:
            offsets.extend(view.span(i, i + 1) for i in range(cursor, start))
            if value:
                offsets.extend([view.span(start, end)] * len(value))
        cursor = end
    return View(name, ''.join(parts), tuple(offsets) if view.whole is None else None, view.whole)


def _normalize(view):
    text = view.text
    if text.isascii():
        return view
    target = normalized(text)
    if target == text:
        return view
    edits = []
    start = 0
    for end in range(1, len(text) + 1):
        if end < len(text) and category(text[end]).startswith('M'):
            continue
        original = text[start:end]
        result = normalized(original)
        if result != original:
            edits.append((start, end, result))
        start = end
    mapped = fragments(view, 'normalized', edits)
    # Rare compositions (e.g. Hangul Jamo) can span starter boundaries.
    return mapped if mapped.text == target else View('normalized', target, whole=view.span(0, len(text)))


def _b64(text):
    token = text.rstrip('=')
    if len(token) % 4 == 1 or ('=' in text and len(text) % 4):
        return b''
    return base64.b64decode(token + '=' * (-len(token) % 4), altchars=b'-_', validate=True)


def _printable(data):
    try:
        text = data.decode('utf-8')
    except UnicodeError:
        return ''
    return text if text and sum(c.isprintable() or c in '\t\r\n' for c in text) * 4 >= len(text) * 3 else ''


def _runs(text):
    yield from ((m.start(), m.end(), m[0], 'base64') for m in B64.finditer(text))
    # The slash before a URL path is syntax but also in the base64 alphabet.
    for path in URL_PATH.finditer(text):
        start = path.start(1)
        for match in re.finditer(r'(?:^|/)([A-Za-z0-9+/_-]{16,}={0,2})', path[1]):
            yield start + match.start(1), start + match.end(1), match[1], 'base64'
    # Local paths and nested argument fragments can carry the same transport.
    for match in re.finditer(r'/([A-Za-z0-9+_-]{16,}={0,2})(?![A-Za-z0-9+_-])', text):
        yield match.start(1), match.end(1), match[1], 'base64'
    yield from ((m.start(), m.end(), m[0], 'hex') for m in HEX.finditer(text) if len(m[0]) % 2 == 0)


def _json_strings(value, depth=0):
    if depth > 10:
        raise ScanError('Nested JSON exceeds exit inspection depth')
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _json_strings(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _json_strings(item, depth + 1)


def views(text, *, json_views=True):
    if len(text.encode('utf-8')) > LIMIT:
        raise ScanError('Text exceeds exit inspection size')
    found, seen = [], set()

    def add(view, b64_depth=0, hex_done=False, json_depth=0):
        if not view.text:
            if not found:
                found.append(view)
            return
        if len(view.text.encode('utf-8')) > LIMIT:
            raise ScanError('Exit inspection view limit')
        for seed in (view, _normalize(view)):
            current = seed
            for round_no in range(4):
                if round_no:
                    edits = [(m.start(), m.end(), bytes.fromhex(m[0].replace('%', '')).decode('utf-8', 'replace'))
                             for m in PERCENT.finditer(current.text)]
                    if not edits:
                        break
                    current = _normalize(fragments(current, 'url', edits))
                    # Keep the decoded transport name even if NFKC also changed it.
                    current = View('url', current.text, current.offsets, current.whole)
                identity = (current.text, current.whole, current.offsets)
                if identity in seen:
                    continue
                if len(found) >= MAX_VIEWS or len(current.text.encode('utf-8')) > LIMIT:
                    raise ScanError('Exit inspection view limit')
                seen.add(identity)
                found.append(current)
                for start, end, token, name in _runs(current.text):
                    if (name == 'base64' and b64_depth >= 2) or (name == 'hex' and hex_done):
                        continue
                    try:
                        decoded = _printable(_b64(token) if name == 'base64' else bytes.fromhex(token))
                    except (ValueError, binascii.Error):
                        continue
                    if decoded:
                        add(View(name, decoded, whole=current.span(start, end)), b64_depth + (name == 'base64'),
                            hex_done or name == 'hex', json_depth)
                trimmed = current.text.lstrip()
                if json_views and trimmed.startswith(('{', '[')):
                    try:
                        doc = json.loads(trimmed)
                    except json.JSONDecodeError:
                        continue
                    if json_depth >= 10:
                        raise ScanError('Exit inspection JSON limit')
                    for item in _json_strings(doc):
                        if item != current.text:
                            add(View('json', item, whole=current.span(0, len(current.text))), b64_depth, hex_done, json_depth + 1)

    add(View('raw', text))
    # Compact/digit views are produced lazily by the canary scanner so they
    # cannot accidentally be used for secret matching or lose digit offsets.
    return found
