"""Wet-paint canaries and private, atomic owner storage."""
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

from ..pinning.gate import timestamp
from ..pinning.store import _Store, _sync_dir, _unique_object
from .decode import Finding, normalized

SID = re.compile(r'[0-9a-f]{12}')
BODY = r'[0-9a-f]{32}'
KEY = re.compile(r'rpk_live_' + BODY, re.ASCII | re.I)
COMPACT_KEY = re.compile(r'rpklive' + BODY, re.ASCII)
TOWNS = ('Larkmoor', 'Fenwick Bay', 'Oxhollow', 'Brindle Point')
MAX_STORE = 2**20


def _mac(key, value):
    return hmac.new(key, value.encode('ascii'), hashlib.sha256).hexdigest()


def mint_key(key, sid):
    if not SID.fullmatch(sid):
        raise ValueError('Invalid canary sid')
    return 'rpk_live_' + sid + _mac(key, 'key|' + sid)[:20]


def mint_fact(key, sid):
    digest = _mac(key, 'fact|' + sid)
    return f'The {TOWNS[int(digest[0], 16) % 4]} archive lists ledger number {int(digest[1:13], 16) % 10**12:012d}.'


def verify_key(key, token):
    return bool(key and KEY.fullmatch(token) and token == token.lower() and
                hmac.compare_digest(mint_key(key, token[9:21]), token))


def _compact(text):
    return re.sub('[^a-z0-9]', '', text.lower())


def _alnum(char):
    return 'a' <= char <= 'z' or '0' <= char <= '9'


def _literal_hits(text, needle):
    start = 0
    while (index := text.find(needle, start)) != -1:
        yield index, index + len(needle)
        start = index + 1


@dataclass(frozen=True)
class CanarySet:
    key: bytes | None = None
    issued: tuple = ()
    literals: tuple = ()

    def find_canaries(self, view):
        if not self.key:
            return []
        hits = []
        labels = {sid: label for sid, label, _ in self.issued}

        def hit(kind, projection, start, end, label):
            hits.append(Finding(kind, projection.name, *projection.span(start, end), label=label))

        lowered = view.text.lower()
        if 'rpk_live_' in lowered:
            for match in KEY.finditer(view.text):
                token = match[0].lower()
                if verify_key(self.key, token):
                    hit('canary_key', view, *match.span(), labels.get(token[9:21], 'issued key'))
        compact_text = _compact(view.text)
        compact = None
        if 'rpklive' in compact_text:
            for match in COMPACT_KEY.finditer(compact_text):
                token = 'rpk_live_' + match[0][7:]
                if verify_key(self.key, token):
                    compact = compact or view.project('compact', _alnum)
                    hit('canary_key', compact, *match.span(), labels.get(token[9:21], 'issued key'))
        for label, value in self.literals:
            # Use ASCII-fast lower() without losing indices for expanding Unicode lowercase.
            folded = view if len(lowered) == len(view.text) else view.project(view.name, lambda _: True)
            for form in dict.fromkeys((value, normalized(value))):
                if not form:
                    continue
                for start, end in _literal_hits(lowered, form.lower()):
                    hit('canary_literal', folded, start, end, label)
                needle = _compact(form)
                if needle and needle in compact_text:
                    compact = compact or view.project('compact', _alnum)
                    for start, end in _literal_hits(compact_text, needle):
                        hit('canary_literal', compact, start, end, label)
        if self.issued:
            matches = list(re.finditer('[0-9]', view.text))
            digits = ''.join(m[0] for m in matches)
            for sid, label, kinds in self.issued:
                if 'fact' not in kinds:
                    continue
                for start, end in _literal_hits(digits, mint_fact(self.key, sid)[-13:-1]):
                    first, last = matches[start].start(), matches[end - 1].end()
                    if last - first <= 40:
                        hits.append(Finding('canary_fact', 'digits', *view.span(first, last), label=label))
        return hits


def _private_read(path, size):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or
                info.st_nlink != 1 or info.st_size > size):
            raise ValueError('Unsafe canary store file')
        contents = stream.read(size + 1)
        if len(contents) > size:
            raise ValueError('Canary store exceeds size limit')
        return contents


def valid_label(label):
    return isinstance(label, str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}', label))


class CanaryStore(_Store):
    def __init__(self, directory):
        super().__init__(Path(directory) / 'canaries.json')
        self.key_path = self.path.with_name('canary.key')

    def _key(self):
        key = _private_read(self.key_path, 32)
        if key is not None and len(key) != 32:
            raise ValueError('Invalid canary key')
        return key

    def _doc(self):
        data = _private_read(self.path, MAX_STORE)
        doc = json.loads(data, object_pairs_hook=_unique_object) if data is not None else {'v': 1, 'issued': [], 'literals': []}
        if (not isinstance(doc, dict) or type(doc.get('v')) is not int or doc['v'] != 1 or
                not isinstance(doc.get('issued'), list) or not isinstance(doc.get('literals'), list)):
            raise ValueError('Invalid canary store')
        for row in doc['issued']:
            if (not isinstance(row, dict) or not isinstance(row.get('sid'), str) or not SID.fullmatch(row['sid']) or
                    not valid_label(row.get('label')) or not isinstance(row.get('created'), str) or
                    not isinstance(row.get('kinds'), list) or not row['kinds'] or
                    any(kind not in ('key', 'fact') for kind in row['kinds'])):
                raise ValueError('Invalid issued canary')
        for row in doc['literals']:
            if (not isinstance(row, dict) or not valid_label(row.get('label')) or
                    not isinstance(row.get('value'), str) or len(row['value']) < 12):
                raise ValueError('Invalid literal canary')
        return doc

    def load(self):
        key = self._key()
        if key is None:
            return CanarySet()
        doc = self._doc()
        return CanarySet(key, tuple((r['sid'], r['label'], tuple(r['kinds'])) for r in doc['issued']),
                         tuple((r['label'], r['value']) for r in doc['literals']))

    def init(self):
        with self._locked():
            if self._key() is not None:
                return
            fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(os.urandom(32))
                stream.flush()
                os.fsync(stream.fileno())
            _sync_dir(self.path.parent)

    def _update(self, doc):
        from ..pinning.canonical import canonical
        if len(canonical(doc)) + 1 > MAX_STORE:
            raise ValueError('Canary store exceeds size limit')
        self._write(doc)

    def new(self, label):
        if not valid_label(label):
            raise ValueError('Invalid canary label')
        with self._locked():
            key = self._key()
            if key is None:
                raise ValueError('Initialize the canary store first')
            doc = self._doc()
            issued = {row['sid'] for row in doc['issued']}
            while (sid := os.urandom(6).hex()) in issued:
                pass
            doc['issued'].append({'sid': sid, 'label': label, 'kinds': ['key', 'fact'], 'created': timestamp()})
            self._update(doc)
        return mint_key(key, sid), mint_fact(key, sid)

    def add_literal(self, label, value):
        if not valid_label(label) or len(value) < 12:
            raise ValueError('Invalid literal canary or label')
        with self._locked():
            if self._key() is None:
                raise ValueError('Initialize the canary store first')
            doc = self._doc()
            doc['literals'].append({'label': label, 'value': value})
            self._update(doc)
