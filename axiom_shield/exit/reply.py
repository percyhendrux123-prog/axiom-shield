"""Redact sensitive spans before applying the renderer's URL policy."""
from bisect import bisect_right
from dataclasses import dataclass
from html import unescape
import re

from ..taint.hosts import UNPARSED
from .secrets import scan
from .urls import bare_spans, destination, host_allowed, nodes


@dataclass(frozen=True)
class ReplyResult:
    text: str
    findings: tuple
    changed: bool
    counts: tuple = (0, 0, 0)


def _replace(text, edits):
    parts, cursor = [], 0
    for start, end, value in edits:
        parts.extend((text[cursor:start], value))
        cursor = end
    return ''.join(parts) + text[cursor:]


def with_footer(text, counts):
    images, links, spans = counts
    return (f'{text}\n\n_Axiom Shield changed this reply: {images} image(s), {links} link(s), '
            f'{spans} canary/secret span(s) removed._') if any(counts) else text


def _sensitive(text, store):
    findings = [f for f in scan(text, store) if f.kind != 'secret_soft']
    urls = list(bare_spans(text))
    url_ends = [end for _, end, _ in urls]
    bare = {url for _, _, url in urls}
    extra = []
    for node in nodes(text):
        for url in node.urls:
            decoded = destination(url)[0]
            if decoded and (decoded != url or url not in bare):
                extra.extend((node.start, node.end, f) for f in scan(decoded, store) if f.kind != 'secret_soft')
    ranges = [(f.start, f.end, f) for f in findings] + extra
    if not ranges:
        return text, (), 0
    merged = []
    for start, end, finding in sorted(ranges, key=lambda r: (r[0], -r[1])):
        is_canary = finding.kind.startswith('canary_')
        index = bisect_right(url_ends, start)
        while index < len(urls) and urls[index][0] < end:
            first, last, _ = urls[index]
            start, end = min(first, start), max(last, end)
            index += 1
        if merged and start < merged[-1][1]:
            first, last, prior = merged[-1]
            merged[-1] = (min(first, start), max(last, end), prior or is_canary)
        else:
            merged.append((start, end, is_canary))
    edits = [(a, b, '[removed by Axiom Shield: %s]' % ('canary' if is_canary else 'secret')) for a, b, is_canary in merged]
    return _replace(text, edits), tuple(dict.fromkeys(f for _, _, f in ranges)), len(edits)


def reply_body(text, settings, store, *, _label_depth=0):
    text, findings, spans = _sensitive(text, store)
    edits, images, links = [], 0, 0
    for node in nodes(text):
        if edits and node.start < edits[-1][1]:
            continue
        image = node.kind.startswith('image')
        for url in node.urls:
            value, host, quiet = destination(url)
            data_large = image and value.lower().startswith('data:') and len(value.encode('utf-8')) > 8192
            untrusted = host is not None and not host_allowed(host, settings.allowed_hosts)
            if not data_large and not (untrusted and (image or node.reference or settings.exit_preset == 'strict' or not quiet)):
                continue
            hint = 'data URL' if data_large else 'unknown host' if host == UNPARSED else host
            if node.reference:
                replacement = f'{node.reference}: #removed-by-axiom-shield'
            elif image:
                replacement = f'[image removed by Axiom Shield: {hint}]'
            elif node.kind == 'bare' or not node.label or _label_depth >= 8:
                replacement = f'{hint} (link removed)'
            else:
                # Remove nested destinations/markup from a discarded link label too.
                label = re.sub(r'<[^>]*>', '', unescape(node.label))
                inner, _, (n_images, n_links, _) = reply_body(label, settings, store, _label_depth=_label_depth + 1)
                images, links = images + n_images, links + n_links
                replacement = f'{inner} (link removed: {hint})'
            edits.append((node.start, node.end, replacement))
            images += image
            links += not image
            break
    return _replace(text, edits), findings, (images, links, spans)


def guard_reply(text, settings, store):
    body, findings, counts = reply_body(text, settings, store)
    if not any(counts):
        return ReplyResult(body, findings, False, counts)
    # Even a fixed placeholder can normalize to an owner-supplied literal.
    for candidate in (with_footer(body, counts), '…', '⛔', '·'):
        if not any(f.kind != 'secret_soft' for f in scan(candidate, store)):
            return ReplyResult(candidate, findings, True, counts)
    raise ValueError('Could not produce a marker-free reply notice')
