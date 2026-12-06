"""Bounded text projections, retaining source spans for safe replacement."""
import base64
import binascii
from dataclasses import dataclass
from html import unescape
import json
import re
from unicodedata import category, normalize

LIMIT = 2**20
MAX_VIEWS = 64
B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
URL_PATH = re.compile(r"(?:[a-z]+:)?//[^/\s<>\"'?#]+/([^\s<>\"'?#)]+)", re.I | re.ASCII)
DATA_BASE64 = re.compile(r'data:[^,\s<>"\']*;base64,([A-Za-z0-9+/_-]+={0,2})', re.I | re.ASCII)
HEX = re.compile(r"[a-fA-F0-9]{24,}")
PERCENT = re.compile(r"(?:%[0-9a-fA-F]{2})+")
ENTITY = re.compile(r'&(?:#(?:[xX][0-9A-Fa-f]+|[0-9]+);?|[A-Za-z][A-Za-z0-9]{0,30};?)')
JSON_TOKEN = re.compile(r'''[{}\[\]:,]|[ \t\r\n]+|"(?:\\.|[^"\\\x00-\x1f])*"|true|false|null|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?''')
# Default_Ignorable_Code_Point in addition to the Cf category. Include reserved
# code points in the property, not just the assigned variation selectors/tags.
IGNORABLE = re.compile(r'[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u3164\ufe00-\ufe0f\uffa0\ufff0-\ufff8\U000e0000-\U000e0fff]')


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
    return IGNORABLE.sub('', ''.join(c for c in normalize('NFKC', text) if category(c) != 'Cf'))


def _entity_value(token):
    if token.startswith('&#'):
        digits = token[2:].rstrip(';')
        hexa = digits.startswith(('x', 'X'))
        digits = (digits[1:] if hexa else digits).lstrip('0') or '0'
        if len(digits) > (6 if hexa else 7):
            return '\ufffd'
        token = '&#' + ('x' if hexa else '') + digits + ';'
    return unescape(token)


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


def _textual(text):
    # Keep the text-candidate floor, but a UTF-8 decoding error by itself is
    # no longer grounds to discard the entire run.
    return bool(text) and sum((c != '\ufffd' and c.isprintable()) or c in '\t\r\n' for c in text) * 4 >= len(text) * 3


def _runs(text):
    yield from ((m.start(), m.end(), m[0], 'base64') for m in B64.finditer(text))
    # A data URL has one base64 body. Slash characters there are not path
    # separators; treating them as such consumes the view cap on ordinary images.
    path_text = DATA_BASE64.sub(lambda m: m[0][:m.start(1) - m.start()] + ' ' * len(m[1]), text)
    # The slash before a URL path is syntax but also in the base64 alphabet.
    for path in URL_PATH.finditer(path_text):
        start = path.start(1)
        for match in re.finditer(r'(?:^|/)([A-Za-z0-9+/_-]{16,}={0,2})', path[1]):
            yield start + match.start(1), start + match.end(1), match[1], 'base64'
    # Local paths and nested argument fragments can carry the same transport.
    for match in re.finditer(r'/([A-Za-z0-9+_-]{16,}={0,2})(?![A-Za-z0-9+_-])', path_text):
        yield match.start(1), match.end(1), match[1], 'base64'
    yield from ((m.start(), m.end(), m[0], 'hex') for m in HEX.finditer(text))


def _alignments(token, name):
    raw = token.rstrip('=')
    quantum, minimum = (4, 16) if name == 'base64' else (2, 24)
    for offset in range(quantum):
        value = raw[offset:]
        if len(value) % quantum == 1:
            value = value[:-1]
        if len(value) >= minimum:
            yield value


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

    def add(view, b64_depth=0, hex_done=False, json_depth=0, html_done=False):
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
                if not html_done:
                    edits = [(m.start(), m.end(), decoded) for m in ENTITY.finditer(current.text)
                             if (decoded := _entity_value(m[0])) != m[0]]
                    if edits:
                        add(fragments(current, 'html', edits), b64_depth, hex_done, json_depth, True)
                for start, end, token, name in _runs(current.text):
                    if (name == 'base64' and b64_depth >= 2) or (name == 'hex' and hex_done):
                        continue
                    for value in _alignments(token, name):
                        try:
                            data = _b64(value) if name == 'base64' else bytes.fromhex(value)
                        except (ValueError, binascii.Error):
                            continue
                        decoded = data.decode('utf-8', 'replace'), data.decode('latin-1')
                        if any(map(_textual, decoded)):
                            for projection in decoded:
                                add(View(name, projection, whole=current.span(start, end)), b64_depth + (name == 'base64'),
                                    hex_done or name == 'hex', json_depth, html_done)
                trimmed = current.text.strip()
                # Markdown often opens with a bracket; only hand complete
                # container candidates to the JSON parser. Valid deep JSON is
                # still subject to the existing fail-closed depth cap.
                if json_views and (trimmed.startswith('{') and trimmed.endswith('}') or
                                   trimmed.startswith('[') and trimmed.endswith(']')):
                    try:
                        doc = json.loads(trimmed)
                    except json.JSONDecodeError:
                        continue
                    except RecursionError as error:
                        # The stdlib parser can exhaust its stack on Markdown
                        # before reporting a non-JSON token. Reject only actual
                        # JSON candidates at the depth limit; lex without recursion.
                        position = 0
                        while token := JSON_TOKEN.match(trimmed, position):
                            position = token.end()
                        if position != len(trimmed):
                            continue
                        raise ScanError('Exit inspection JSON limit') from error
                    if json_depth >= 10:
                        raise ScanError('Exit inspection JSON limit')
                    for item in _json_strings(doc):
                        if item != current.text:
                            add(View('json', item, whole=current.span(0, len(current.text))), b64_depth, hex_done, json_depth + 1, html_done)

    add(View('raw', text))
    # Compact/digit views are produced lazily by the canary scanner so they
    # cannot accidentally be used for secret matching or lose digit offsets.
    return found
