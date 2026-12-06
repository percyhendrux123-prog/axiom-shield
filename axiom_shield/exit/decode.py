"""Bounded text projections, retaining source spans for safe replacement."""
import base64
import binascii
from bisect import bisect_right
from dataclasses import dataclass, replace
from html import unescape
import json
import re
from unicodedata import category, normalize

LIMIT = 2**20
# Per view: 24 base64 children (4 alignments x 2 projections x 3 overlap
# lanes), 4 hex, 1 HTML, 1 JSON. Each child exposes up to 8 raw/normalized/
# percent views. Sum 8^(1+b+h+e+j) * multinomial(b,h,e,j) * 24^b * 4^h
# for b<=2, h/e<=1, j<=10 (all orders): < 2^70, independent of run count.
MAX_VIEWS = 2**70
B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
URL_PATH = re.compile(r"//[^/\s<>\"'?#]+/([^\s<>\"'?#)]+)", re.ASCII)
DATA_BASE64 = re.compile(r'data:[^,\s<>"\']*;base64,([A-Za-z0-9+/_-]+={0,2})', re.I | re.ASCII)
HEX = re.compile(r"[a-fA-F0-9]{24,}")
PERCENT = re.compile(r"(?:%[0-9a-fA-F]{2})+")
ENTITY = re.compile(r'&(?:#(?:[xX][0-9A-Fa-f]+|[0-9]+);?|[A-Za-z][A-Za-z0-9]{0,30};?)')
JSON_TOKEN = re.compile(r'''[{}\[\]:,]|[ \t\r\n]+|"(?:\\.|[^"\\\x00-\x1f])*"|true|false|null|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?''')
JSON_ATOM = re.compile(r'"[A-Za-z0-9]*"')
SURROGATE = re.compile(r'[\ud800-\udfff]')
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
    mapping: tuple | None = None

    def span(self, start, end):
        if self.whole is not None:
            return self.whole
        if self.mapping is not None:
            parent, ends, changes = self.mapping

            def point(pos):
                index = bisect_right(ends, pos)
                if index < len(ends) and changes[index][0] <= pos:
                    return changes[index][3]
                if index:
                    pos += changes[index - 1][4] - ends[index - 1]
                return parent.span(pos, pos + 1)

            return point(start) if end == start + 1 else (point(start)[0], point(end - 1)[1])
        if self.offsets is None:
            return start, end
        return self.offsets[start][0], self.offsets[end - 1][1]

    def pieces(self):
        # The unchanged context remains in the combined view and has already
        # been inspected by the parent. Keep replaced regions independent as
        # before so regex boundaries and nested JSON parsing still work.
        if self.mapping is not None:
            yield from self.mapping[2]
        else:
            yield 0, len(self.text), self.text, self.whole, len(self.text)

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


def fragments(view, name, edits, *, isolated=False):
    if not edits:
        return view
    if isolated:
        parts, changes, cursor, delta = [], [], 0, 0
        for start, end, value in edits:
            parts.extend((view.text[cursor:start], value))
            out = start + delta
            changes.append((out, out + len(value), value, view.span(start, end), end))
            cursor = end
            delta += len(value) - (end - start)
        parts.append(view.text[cursor:])
        return View(name, ''.join(parts), mapping=(view, tuple(row[1] for row in changes), tuple(changes)))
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
    # separators; treating them as such does redundant work on ordinary images.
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
            yield offset, value


def _projections(token, name):
    for offset, value in _alignments(token, name):
        try:
            data = _b64(value) if name == 'base64' else bytes.fromhex(value)
        except (ValueError, binascii.Error):
            continue
        decoded = data.decode('utf-8', 'replace'), data.decode('latin-1')
        # A textual run keeps both interpretations, including damaged UTF-8.
        if any(map(_textual, decoded)):
            for index, projection in enumerate(decoded):
                yield 2 * offset + index, projection


def _batches(current, b64_allowed, hex_allowed, cache):
    groups = {}
    for loc, _, text, _, _ in current.pieces():
        for start, end, token, name in _runs(text):
            if not (b64_allowed if name == 'base64' else hex_allowed):
                continue
            key = token, name
            if key not in cache:
                cache[key] = tuple(_projections(token, name))
            for index, value in cache[key]:
                groups.setdefault((name, index), []).append((loc + start, loc + end, value))
    for (name, _), edits in groups.items():
        # Whole runs, URL paths and local segments are each non-overlapping.
        # Pack overlaps into three lanes at most without dropping candidates.
        lanes = []
        for edit in sorted(set(edits)):
            for lane in lanes:
                if lane[-1][1] <= edit[0]:
                    lane.append(edit)
                    break
            else:
                lanes.append([edit])
        for lane in lanes:
            yield fragments(current, name, lane, isolated=True)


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


def _json_edits(text, depth):
    trimmed = text.strip()
    if not (trimmed.startswith('{') and trimmed.endswith('}') or trimmed.startswith('[') and trimmed.endswith(']')):
        return
    try:
        doc = json.loads(trimmed)
    except json.JSONDecodeError:
        return
    except RecursionError as error:
        # Markdown can exhaust the parser stack before a non-JSON token.
        position = 0
        while token := JSON_TOKEN.match(trimmed, position):
            position = token.end()
        if position != len(trimmed):
            return
        raise ScanError('Exit inspection JSON limit') from error
    if depth >= 10:
        raise ScanError('Exit inspection JSON limit')
    for _ in _json_strings(doc):  # Validate structural depth even without string fields.
        pass
    for match in JSON_TOKEN.finditer(text):
        token = match[0]
        # Quotes already fence ASCII atoms for raw matching and carrier
        # decoding. Do not build an edit for every ID or short list entry.
        if token.startswith('"') and not JSON_ATOM.fullmatch(token):
            # Escaped unpaired surrogates are not Unicode scalar values.
            # Inspect surrounding text losslessly, as for invalid UTF-8.
            yield match.start(), match.end(), SURROGATE.sub('\ufffd', json.loads(token))


def _percent(token):
    return bytes.fromhex(token.replace('%', '')).decode('utf-8', 'replace')


def _transform(view, name, pattern, decode):
    if view.mapping is None:
        changed = fragments(view, name, [(m.start(), m.end(), value) for m in pattern.finditer(view.text)
                                         if (value := decode(m[0])) != m[0]])
        return replace(_normalize(changed), name=name) if name == 'url' and changed is not view else changed
    edits = []
    for start, end, piece, _, _ in view.pieces():
        result = pattern.sub(lambda m: decode(m[0]), piece)
        if result != piece:
            edits.append((start, end, normalized(result) if name == 'url' else result))
    return fragments(view, name, edits, isolated=True)


def _normalize_pieces(view):
    if view.mapping is None:
        return _normalize(view)
    return fragments(view, 'normalized', [(a, b, value) for a, b, part, _, _ in view.pieces()
                                          if not part.isascii() and (value := normalized(part)) != part], isolated=True)


def views(text, *, json_views=True):
    if len(text.encode('utf-8')) > LIMIT:
        raise ScanError('Text exceeds exit inspection size')
    found, seen, cache = [], set(), {}

    def add(view, b64_depth=0, hex_done=False, json_depth=0, html_done=False):
        if not view.text:
            if not found:
                found.append(view)
            return
        for seed in (view, _normalize_pieces(view)):
            current = seed
            for round_no in range(4):
                if round_no:
                    decoded = _transform(current, 'url', PERCENT, _percent)
                    if decoded is current:
                        break
                    current = decoded
                identity = (current.text, current.whole, current.offsets, current.mapping[2] if current.mapping else None)
                if identity in seen:
                    continue
                if len(found) >= MAX_VIEWS:
                    raise ScanError('Exit inspection view limit')
                # A batch is several independent inspected texts. Apply the
                # same byte cap to each, not to their aggregate plus raw context.
                if any(len(part.encode('utf-8')) > LIMIT for _, _, part, _, _ in current.pieces()):
                    raise ScanError('Exit inspection decoded size limit')
                seen.add(identity)
                found.append(current)
                if not html_done:
                    decoded = _transform(current, 'html', ENTITY, _entity_value)
                    if decoded is not current:
                        add(decoded, b64_depth, hex_done, json_depth, True)
                if b64_depth < 2 or not hex_done:
                    for child in _batches(current, b64_depth < 2, not hex_done, cache):
                        add(child, b64_depth + (child.name == 'base64'), hex_done or child.name == 'hex', json_depth, html_done)
                if json_views:
                    edits = [(loc + a, loc + b, value) for loc, _, part, _, _ in current.pieces()
                             for a, b, value in _json_edits(part, json_depth)]
                    if edits:
                        add(fragments(current, 'json', edits, isolated=True), b64_depth, hex_done, json_depth + 1, html_done)

    add(View('raw', text))
    # Compact/digit views are produced lazily by the canary scanner so they
    # cannot accidentally be used for secret matching or lose digit offsets.
    return found
