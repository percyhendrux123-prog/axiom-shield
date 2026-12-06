"""Secret-shaped strings are detected, never authenticated."""
import re

from ..vendor.keyleash_rules import RULES
from .canary import verify_key
from .decode import Finding, View, views

ADDED = (
    ('aws', 'AWS access key ID', r'(?<![A-Z0-9])(AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])', False),
    ('slack', 'Slack token', r'xox[abprs]-[A-Za-z0-9-]{10,}', False),
    ('stripe', 'Stripe live credential', r'(?:sk|rk)_live_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9]{20,}', False),
    ('telegram', 'Telegram bot token', r'(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])', False),
    ('jwt', 'JWT', r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', False),
    ('wetpaint', 'wetpaint-style key', r'rpk_live_[0-9a-f]{32}', True),
    ('http_auth', 'HTTP authorization credential', r'''\bAuthorization["']?[ \t]*:[ \t]*["']?(?:Bearer|Basic|Token)[ \t]+(?!\$|\{\{)([^\s"'<>;,]{16,})''', True),
)
SECRET_RULES = {rule: (name, re.compile(pattern, re.ASCII | (re.I if ignore_case else 0)))
                for rule, name, pattern, ignore_case in RULES + ADDED}
# Exact public example from the AWS documentation; never match arbitrary look-alike words.
DOC_EXAMPLES = {'AKIA' + 'IOSFODNN7EXAMPLE'}
# Stripe's live matcher already excludes these. The generic credential rules
# also know these particular prefixes, but no provider's live rule is exempted.
STRIPE_TEST = re.compile(r'(?:sk|pk)_test_[A-Za-z0-9]+\Z')


def find_secrets(view, store):
    if view.name in ('compact', 'digits'):
        return []
    hits = []
    for rule, (_, pattern) in SECRET_RULES.items():
        for match in pattern.finditer(view.text):
            value = match[1] if rule in ('possible', 'http_auth') else match[0]
            if value in DOC_EXAMPLES or (rule in ('possible', 'http_auth') and STRIPE_TEST.fullmatch(value)):
                continue
            if rule == 'wetpaint' and verify_key(store.key, value.lower()):
                continue
            span = match.span(1 if rule == 'http_auth' else 0)
            hits.append(Finding('secret_soft' if rule == 'possible' else 'secret', view.name,
                                *view.span(*span), rule=rule))
    return hits


def scan(text, store, *, json_views=True):
    findings, cache = [], {}
    for view in views(text, json_views=json_views):
        for _, _, part, whole, _ in view.pieces():
            if not part:
                continue
            if view.mapping is None:
                findings.extend(store.find_canaries(view))
                findings.extend(find_secrets(view, store))
                continue
            key = view.name, part
            if key not in cache:
                piece = View(view.name, part, whole=(0, 0))
                cache[key] = store.find_canaries(piece) + find_secrets(piece, store)
            findings.extend(Finding(f.kind, f.view, *whole, f.rule, f.label) for f in cache[key])
    return list(dict.fromkeys(findings))
