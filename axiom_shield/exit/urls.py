"""Conservative renderer-facing URL recognition; no fetching or resolving."""
from dataclasses import dataclass
from html import unescape
import re
from urllib.parse import urlsplit

from ..taint.hosts import UNPARSED, url_host

_REMOTE = r'(?:(?:https?|ftp|wss?):|[/\\]{2})'
REMOTE = re.compile('^' + _REMOTE, re.I | re.ASCII)
URL = re.compile(r'(?<![\w:/])' + _REMOTE + r'''[^\s<>"'`]+''', re.I | re.ASCII)
FENCE = re.compile(r'^ {0,3}(`{3,}|~{3,})([^\r\n]*)')
LIST = re.compile(r'^ {0,3}(?:[-*+]|[0-9]{1,9}[.)])[ \t]+')
RAW_OPEN = re.compile(r'^ {0,3}<(pre|style)(?=[\s/>])', re.I)
RAW_CLOSE = {tag: re.compile(r'</' + tag + r'\s*>', re.I) for tag in ('pre', 'style')}
TICKS = re.compile(r'(?<!`)`+(?!`)')
TAG = re.compile(r'''<([a-z][a-z0-9:_-]*)(?=[\t\n\r\f >]|/>)(?:[^<>"']|"[^"]*"|'[^']*')*>''', re.I | re.ASCII)
ATTR = re.compile(r'''([^\s=<>/'"]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?''', re.ASCII)
REFERENCE = re.compile(r'''^(?:[ \t]*>)*[ \t]*(?:(?:[-*+]|[0-9]{1,9}[.)])[ \t]+)*(\[([^\]\n]+)\]:[ \t]*(?:\r?\n[ \t]*)?)(<[^>\n]+>|[^\s]+)[^\n]*''', re.M)
BRACKET = re.compile(r'\\[\\\[\]!]|[\[\]]|\r?\n[ \t]*\r?\n')
REF_LABEL = re.compile(r'[ \t]*\[([^\[\]\r\n]{0,999})\]')
INLINE_TAIL = re.compile(r'''\s*(?:(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\))\s*)?\)''')
AUTO = re.compile('<(' + _REMOTE + r'[^<>\s]+)>', re.I | re.ASCII)
CLOSE_ANCHOR = re.compile(r'</a\s*>', re.I | re.ASCII)
CONTROL = re.compile(r'[\x00-\x1f]')
TRIM = re.compile(r'^[\x00-\x20<>]+|[\x00-\x20<>]+$')
CSS_URL = re.compile(r'''\burl\([ \t\r\n\f]*(?:"([^"]*)"|'([^']*)'|([^\s)]+))[ \t\r\n\f]*\)''', re.I | re.ASCII)
IMAGE_ATTRS = {'src', 'poster', 'background', 'data'}
LONG_PATH = re.compile(r'[A-Za-z0-9+/=_-]{24,}')
ESCAPE = re.compile(r'\\([!"#$%&\'()*+,\-./:;<=>?@\[\\\]^_`{|}~])')


@dataclass(frozen=True)
class Node:
    start: int
    end: int
    kind: str
    urls: tuple
    label: str = ''
    reference: str = ''


def host_allowed(host, allowed_hosts):
    return host != UNPARSED and any(host == item or (item.startswith('*.') and host.endswith(item[1:]))
                                     for item in allowed_hosts)


def destination(value):
    value = TRIM.sub('', unescape(ESCAPE.sub(r'\1', value)))
    scheme, sep, _ = value.partition(':')
    if sep and CONTROL.search(scheme) and REMOTE.match(CONTROL.sub('', scheme) + ':'):
        return value, UNPARSED, False
    value = re.sub(r'[\t\r\n]', '', value)
    if not REMOTE.match(value):
        return value, None, False
    if '\\' in value:
        return value, UNPARSED, False
    if value.startswith('//'):
        url = 'https:' + value
    else:
        scheme, _, rest = value.partition(':')
        url = scheme + '://' + rest.lstrip('/')
    host = url_host(url)
    if host == UNPARSED:
        return value, host, False
    parts = urlsplit(url)
    quiet = ('@' not in parts.netloc and '?' not in url and '#' not in url and len(parts.path) <= 80 and
             not any(LONG_PATH.search(segment) for segment in parts.path.split('/')))
    return value, host, quiet


def _code(text):
    ranges, start, fence, offset = [], 0, '', 0
    paragraph = listing = indent = False
    raw = ''
    # HTML markup cannot contribute code delimiters. Keep the scanner's offsets.
    tags = iter(TAG.finditer(text))
    tag = next(tags, None)
    for line in re.findall(r'[^\r\n]+(?:\r\n|\r|\n)?|\r\n|\r|\n', text):
        mark = FENCE.match(line)
        opening = RAW_OPEN.match(line)
        while tag and tag.end() <= offset:
            tag = next(tags, None)
        in_tag = bool(tag and tag.start() < offset < tag.end())
        if fence:
            if mark and mark[1][0] == fence[0] and len(mark[1]) >= len(fence) and not mark[2].strip():
                ranges.append((start, offset + len(line)))
                fence = ''
                paragraph = indent = False
        elif raw or opening:
            raw = raw or opening[1].lower()
            if RAW_CLOSE[raw].search(line):
                raw = ''
            paragraph = indent = False
        elif in_tag:
            paragraph = indent = False
        elif mark and (mark[1][0] == '~' or '`' not in mark[2]):
            start, fence = offset, mark[1]
        elif not line.strip():
            paragraph = False
        elif line.startswith(('    ', '\t')):
            if not listing and (indent or not paragraph):
                ranges.append((offset, offset + len(line)))
                indent = True
        else:
            indent = False
            listing = bool(LIST.match(line)) or (listing and line.startswith(' '))
            paragraph = True
        offset += len(line)
    if fence:
        ranges.append((start, len(text)))
    # Inline delimiter pairs cannot cross a blank line or a fenced block.
    fenced = ranges + [(len(text), len(text))]
    cursor = 0
    for start, end in fenced:
        segment = text[cursor:start]
        block = cursor
        for part in re.split(r'(\r?\n[ \t]*\r?\n)', segment):
            tags = iter(TAG.finditer(part))
            tag = next(tags, None)
            ticks = []
            for tick in TICKS.finditer(part):
                index = tick.start()
                while tag and tag.end() <= index:
                    tag = next(tags, None)
                before = index
                while before and part[before - 1] == '\\':
                    before -= 1
                eligible = (index - before) % 2 == 0 and not (tag and tag.start() <= index)
                ticks.append((tick, eligible))
            following = {}
            pairs = {}
            for tick, eligible in reversed(ticks):
                if not eligible:
                    # An unclear delimiter is not evidence that a surrounding
                    # span is code. Do not pair across it.
                    following.clear()
                    continue
                if tick[0] in following:
                    pairs[tick.start()] = following[tick[0]]
                following[tick[0]] = tick.end()
            until = 0
            for tick, _ in ticks:
                if tick.start() >= until and tick.start() in pairs:
                    until = pairs[tick.start()]
                    ranges.append((block + tick.start(), block + until))
            block += len(part)
        cursor = end
    return sorted(ranges)


def _inline(text, start):
    pos = start
    while pos < len(text) and text[pos].isspace():
        pos += 1
    first = pos
    if text[pos:pos + 1] == '<':
        end = text.find('>', pos + 1)
        if end < 0 or '\n' in text[pos:end]:
            return None
        first, pos, last = pos + 1, end + 1, end
    else:
        depth = 0
        while pos < len(text):
            c = text[pos]
            if c == '\\' and pos + 1 < len(text) and text[pos + 1] in '()':
                pos += 2
                continue
            if c == '(':
                depth += 1
            elif c == ')':
                if depth == 0:
                    break
                depth -= 1
            elif c.isspace():
                break
            pos += 1
        last = pos
    tail = INLINE_TAIL.match(text, pos)
    if tail is None or re.search(r'\r?\n[ \t]*\r?\n', tail[0]) or first == last:
        return None
    return tail.end(), text[first:last]


def _srcset(value):
    # srcset takes URLs followed by optional density/width descriptors. At
    # least the first comma in a data URL belongs to that URL, not the list.
    for match in re.finditer(r'(?:^|,)\s*(data:[^\s,]*,[^\s,]*|[^\s,]+)[^,]*', value, re.I):
        yield match[1]


def _css_urls(value):
    for match in CSS_URL.finditer(value):
        yield next(part for part in match.groups() if part is not None)


def _ref(label):
    return ' '.join(label.split()).lower()


def _brackets(text, visible):
    # One stack over bracket tokens; an arbitrarily deep literal label does not
    # retry every possible start or recurse. The reply scanner caps input bytes.
    stack, images, links = [], set(), []
    for m in BRACKET.finditer(visible):
        token, pos = m[0], m.start()
        if token == '[':
            stack.append(pos)
        elif token == ']' and stack:
            opening = stack.pop()
            end = m.end()
            image = opening > 0 and visible[opening - 1] == '!'
            if visible[end:end + 1] == '(' and (parsed := _inline(text, end + 1)):
                last, url = parsed
                links.append(Node(opening - image, last, 'image' if image else 'link', (url,), visible[opening + 1:pos]))
            elif image:
                explicit = REF_LABEL.match(visible, end)
                label = explicit[1] if explicit and explicit[1] else (visible[opening + 1:pos] if pos - opening <= 1000 else '')
                if label:
                    images.add(_ref(label))
        elif token.startswith(('\r', '\n')):
            stack.clear()
    return images, links


def bare_spans(text):
    for m in URL.finditer(text):
        value = m[0].rstrip('.,;:!?]')
        while value.endswith(')') and value.count(')') > value.count('('):
            value = value[:-1]
        if value:
            yield m.start(), m.start() + len(value), value


def nodes(text):
    code = _code(text)
    # Blanking preserves offsets, including whitespace so line anchors still work.
    parts, cursor = [], 0
    for start, end in code:
        parts.extend((text[cursor:start], re.sub(r'[^\n\r]', ' ', text[start:end])))
        cursor = end
    visible = ''.join(parts) + text[cursor:]
    image_refs, candidates = _brackets(text, visible)
    for m in REFERENCE.finditer(visible):
        candidates.append(Node(m.start(1), m.end(), 'image_ref' if _ref(m[2]) in image_refs else 'link_ref', (m[3],), reference=f'[{m[2]}]'))

    for m in TAG.finditer(visible):
        tag = m[1].lower()
        urls, href = [], ''
        for attr in ATTR.finditer(text, m.end(1), m.end() - 1):
            value = next((group for group in attr.groups()[1:] if group is not None), '')
            key = attr[1].lower()
            if key in IMAGE_ATTRS or (tag in ('image', 'use') and key in ('href', 'xlink:href')):
                urls.append(value)
            elif key == 'srcset':
                urls.extend(_srcset(unescape(value)))
            elif key == 'style':
                urls.extend(_css_urls(unescape(value)))
            elif tag == 'a' and key == 'href':
                href = value
        end = m.end()
        if tag == 'style':
            close = RAW_CLOSE['style'].search(visible, end)
            urls.extend(_css_urls(text[end:close.start() if close else len(text)]))
            end = close.end() if close else len(text)
        if urls:
            candidates.append(Node(m.start(), end, 'image', tuple(urls)))
        if href:
            close = CLOSE_ANCHOR.search(visible, m.end())
            label = text[m.end():close.start()] if close else ''
            candidates.append(Node(m.start(), close.end() if close else m.end(), 'link', (href,), label))
    candidates.extend(Node(m.start(), m.end(), 'bare', (m[1],)) for m in AUTO.finditer(visible))
    candidates.extend(Node(start, end, 'bare', (value,)) for start, end, value in bare_spans(visible))
    structured_end = bare_end = 0
    for node in sorted(candidates, key=lambda n: (n.start, -n.end)):
        if node.kind == 'bare':
            if node.start < max(structured_end, bare_end):
                continue
            bare_end = node.end
        else:
            structured_end = max(structured_end, node.end)
        yield node
