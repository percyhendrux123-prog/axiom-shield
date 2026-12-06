"""Conservative renderer-facing URL recognition; no fetching or resolving."""
from dataclasses import dataclass
from html import unescape
import re
from urllib.parse import urlsplit

from ..taint.hosts import UNPARSED, url_host
from .decode import ENTITY, View, _entity_value, fragments

_REMOTE = r'(?:(?:https?|ftp|wss?):|[/\\]{2})'
REMOTE = re.compile('^' + _REMOTE, re.I | re.ASCII)
URL = re.compile(r'(?<![\w:/])' + _REMOTE + r'''[^\s<>"'`]+''', re.I | re.ASCII)
FENCE = re.compile(r'^ {0,3}(`{3,}|~{3,})([^\r\n]*)')
LIST = re.compile(r'^ {0,3}(?:[-*+]|[0-9]{1,9}[.)])[ \t]+')
RAW_OPEN = re.compile(r'^ {0,3}<(pre|style)(?=[\s/>])', re.I)
RAW_CLOSE = {tag: re.compile(r'</' + tag + r'\s*>', re.I) for tag in ('pre', 'style')}
TICKS = re.compile(r'(?<!`)`+(?!`)')
TAG = re.compile(r'''<([a-z][a-z0-9:_-]*)(?=[\t\n\r\f />])(?:[^<>"']|"[^"]*"|'[^']*')*>''', re.I | re.ASCII)
ATTR = re.compile(r'''([^\s=<>/'"]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?''', re.ASCII)
REFERENCE = re.compile(r'''^(?:[ \t]*>)*[ \t]*(?:(?:[-*+]|[0-9]{1,9}[.)])[ \t]+)*(\[([^\]\n]+)\]:[ \t]*(?:\r?\n[ \t]*)?)(<[^>\n]+>|[^\s]+)[^\n]*''', re.M)
BRACKET = re.compile(r'\\[\\\[\]!]|[\[\]]|\r?\n[ \t]*\r?\n')
INLINE_TAIL = re.compile(r'''\s*(?:(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\))\s*)?\)''')
AUTO = re.compile('<(' + _REMOTE + r'[^<>\s]+)>', re.I | re.ASCII)
CLOSE_ANCHOR = re.compile(r'</a\s*>', re.I | re.ASCII)
CONTROL = re.compile(r'[\x00-\x1f]')
TRIM = re.compile(r'^[\x00-\x20<>]+|[\x00-\x20<>]+$')
CSS_SPACE = r'[ \t\r\n\f]'
# Consume escapes atomically, including the optional hex terminator. Each
# spelling has one tokenization even when the surrounding quote is unclosed.
CSS_HEX = r'(?:[a-fA-F0-9]{6}|[a-fA-F0-9]{1,5}(?![a-fA-F0-9]))'
CSS_END = rf'(?:\r\n|\r(?!\n)|[ \t\n\f]|(?!{CSS_SPACE}))'
CSS_OTHER = r'(?:\r\n|\r(?!\n)|[^a-fA-F0-9\r])'
CSS_ESC = rf'\\(?:{CSS_HEX}{CSS_END}|{CSS_OTHER})'
CSS_STRING = rf""""(?:{CSS_ESC}|[^"\\\r\n\f])*"|'(?:{CSS_ESC}|[^'\\\r\n\f])*'"""
CSS_NAME = rf'(?:{CSS_ESC}|[-_a-zA-Z0-9])+'
CSS_TOKEN = re.compile(rf'(?P<skip>/\*[\s\S]*?(?:\*/|\Z)|{CSS_SPACE}+)|(?P<string>{CSS_STRING})|'
                       rf'(?P<func>{CSS_NAME})\(|@(?P<at>{CSS_NAME})|{CSS_NAME}|[\s\S]')
CSS_ARGUMENT = re.compile(rf'''{CSS_SPACE}*(?:({CSS_STRING})|((?:{CSS_ESC}|[^ \t\r\n\f\\'"()])+)){CSS_SPACE}*\)''')
CSS_DECODE = re.compile(rf'\\(?:({CSS_HEX}){CSS_END}|({CSS_OTHER}))')
IMAGE_ATTRS = {'src', 'poster', 'background', 'data', 'lowsrc', 'dynsrc'}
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


def destination(value, *, render_decoded=False):
    if not render_decoded:
        value = unescape(ESCAPE.sub(r'\1', value))
    value = TRIM.sub('', value)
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
    if tail is None or re.search(r'\r?\n[ \t]*\r?\n', tail[0]):
        return None
    return tail.end(), text[first:last]


def _srcset(value):
    # srcset takes URLs followed by optional density/width descriptors. At
    # least the first comma in a data URL belongs to that URL, not the list.
    for match in re.finditer(r'(?:^|,)\s*(data:[^\s,]*,[^\s,]*|[^\s,]+)[^,]*', value, re.I):
        yield match[1]


def _css_urls(value):
    def decode(match):
        if match[1]:
            point = int(match[1], 16)
            return chr(point) if 0 < point <= 0x10ffff and not 0xd800 <= point <= 0xdfff else '\ufffd'
        return '' if match[2][0] in '\r\n\f' else match[2]

    functions, importing = [], False
    for token in CSS_TOKEN.finditer(value):
        if token['skip']:
            continue
        if token['string'] and (importing or functions and functions[-1] in ('image-set', '-webkit-image-set')):
            yield CSS_DECODE.sub(decode, token[0][1:-1])
        if token['func']:
            name = CSS_DECODE.sub(decode, token['func']).lower()
            functions.append(name)
            if name == 'url' and (arg := CSS_ARGUMENT.match(value, token.end())):
                yield CSS_DECODE.sub(decode, arg[1][1:-1] if arg[1] else arg[2])
        elif token[0] == '(':
            functions.append('')
        elif token[0] == ')' and functions:
            functions.pop()
        importing = bool(token['at'] and CSS_DECODE.sub(decode, token['at']).lower() == 'import')


def _brackets(text, visible, *, images):
    # One stack over bracket tokens; an arbitrarily deep literal label does not
    # retry every possible start or recurse. The reply scanner caps input bytes.
    stack, candidates, has_reference = [], [], False
    pending = 0
    for m in BRACKET.finditer(visible):
        token, pos = m[0], m.start()
        if token == '[':
            stack.append(pos)
            pending += images and pos > 0 and visible[pos - 1] == '!'
        elif token == ']' and stack:
            opening = stack.pop()
            end = m.end()
            image = opening > 0 and visible[opening - 1] == '!'
            if image != images:
                continue
            pending -= image
            if visible[end:end + 1] == '(' and (parsed := _inline(text, end + 1)):
                last, url = parsed
                if url:
                    candidates.append(Node(opening - image, last, 'image' if image else 'link', (url,),
                                           '' if image else visible[opening + 1:pos]))
            elif image:
                has_reference = True
        elif token.startswith(('\r', '\n')):
            has_reference |= pending > 0
            pending = 0
            stack.clear()
    # An ambiguous image opener isn't proof that the URL is plain text.
    return candidates, has_reference or pending > 0


def bare_spans(text):
    for m in URL.finditer(text):
        value = m[0].rstrip('.,;:!?]')
        while value.endswith(')') and value.count(')') > value.count('('):
            value = value[:-1]
        if value:
            yield m.start(), m.start() + len(value), value


def image_nodes(text):
    # Deliberately independent of Markdown code ranges and link recognition.
    candidates, has_reference = _brackets(text, text, images=True) if '![' in text else ([], False)
    style_until = 0
    for m in TAG.finditer(text):
        tag, urls = m[1].lower(), []
        for key, value in _attributes(text, m):
            if key in IMAGE_ATTRS or (tag != 'a' and key in ('href', 'xlink:href')):
                urls.append(unescape(value))
            elif key == 'srcset':
                urls.extend(_srcset(unescape(value)))
            elif key == 'style':
                urls.extend(_css_urls(unescape(value)))
        end = m.end()
        if tag == 'style' and m.start() >= style_until:
            close = RAW_CLOSE['style'].search(text, end)
            urls.extend(_css_urls(text[end:close.start() if close else len(text)]))
            end = close.end() if close else len(text)
            style_until = end
        if urls:
            candidates.append(Node(m.start(), end, 'image_html', tuple(urls)))
    return candidates, has_reference


def _attributes(text, tag):
    for attr in ATTR.finditer(text, tag.end(1), tag.end() - 1):
        yield attr[1].lower(), next((g for g in attr.groups()[1:] if g is not None), '')


def reference_urls(text):
    # The whole reply is in scope; no reference-definition or code parsing.
    view = View('raw', text)
    decoded = fragments(view, 'escaped', [(m.start(), m.end(), m[1]) for m in ESCAPE.finditer(text)])
    decoded = fragments(decoded, 'html', [(m.start(), m.end(), value) for m in ENTITY.finditer(decoded.text)
                                         if (value := _entity_value(m[0])) != m[0]])
    for source in (view,) if decoded is view else (view, decoded):
        for start, end, value in bare_spans(source.text):
            first, last = source.span(start, end)
            yield first, last, value


def link_nodes(text, image_reference=False):
    code = _code(text)
    # Blanking preserves offsets, including whitespace so line anchors still work.
    parts, cursor = [], 0
    for start, end in code:
        parts.extend((text[cursor:start], re.sub(r'[^\n\r]', ' ', text[start:end])))
        cursor = end
    visible = ''.join(parts) + text[cursor:]
    candidates, _ = _brackets(text, visible, images=False)
    for m in REFERENCE.finditer(visible):
        candidates.append(Node(m.start(1), m.end(), 'image_ref' if image_reference else 'link_ref', (m[3],), reference=f'[{m[2]}]'))

    for m in TAG.finditer(visible):
        if m[1].lower() != 'a':
            continue
        href = next((value for key, value in reversed(list(_attributes(text, m))) if key == 'href'), '')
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


def nodes(text):
    images, has_reference = image_nodes(text)
    yield from images
    yield from link_nodes(text, has_reference)
