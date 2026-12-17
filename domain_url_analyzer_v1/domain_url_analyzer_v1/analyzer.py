"""Offline domain/URL inspection. No DNS, HTTP, URL generation or external queries."""
from __future__ import annotations

import argparse
import csv
import ctypes
import ctypes.util
import ipaddress
import json
import re
import sys
import unicodedata
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import idna


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class HostInfo:
    ascii: str
    unicode: str
    registrable: str | None
    label: str | None
    suffix: str | None
    subdomain: str | None
    ip: bool = False


class Skeleton:
    """Unicode skeleton via PyICU, Linux ICU, or a portable fallback."""
    def __init__(self):
        try:
            import icu
            self.checker = icu.SpoofChecker()
            self.backend = f"PyICU ({icu.ICU_VERSION})"
            self._get = lambda value: self.checker.getSkeleton(0, value)
        except ImportError:
            libname = ctypes.util.find_library('icui18n')
            if not libname:
                self.backend = 'portable Unicode fallback'
                self._get = self._get_portable
            else:
                self.lib = ctypes.CDLL(libname)
                version = re.search(r'\.so\.(\d+)', libname)
                def symbol(name):
                    for candidate in (name, name + '_' + version.group(1) if version else name):
                        if hasattr(self.lib, candidate):
                            return getattr(self.lib, candidate)
                    raise RuntimeError(f'ICU symbol unavailable: {name}')
                self._open = symbol('uspoof_open')
                self._open.argtypes = [ctypes.POINTER(ctypes.c_int32)]
                self._open.restype = ctypes.c_void_p
                self._close = symbol('uspoof_close')
                self._close.argtypes = [ctypes.c_void_p]
                self._close.restype = None
                self._skeleton = symbol('uspoof_getSkeletonUTF8')
                self._skeleton.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p,
                                          ctypes.c_int32, ctypes.c_void_p, ctypes.c_int32,
                                          ctypes.POINTER(ctypes.c_int32)]
                self._skeleton.restype = ctypes.c_int32
                status = ctypes.c_int32(0)
                self._handle = self._open(ctypes.byref(status))
                if status.value > 0 or not self._handle:
                    raise RuntimeError(f'ICU initialization failed (status {status.value}).')
                self.backend = f'system ICU ({libname})'
                self._get = self._get_c

    def get(self, value):
        """Return a consistent skeleton, including common ASCII lookalikes."""
        skeleton = self._get(value).casefold()
        return (skeleton.replace('0', 'o').replace('rn', 'm')
                .replace('cl', 'd').replace('vv', 'w'))

    @staticmethod
    def _get_portable(value):
        confusable = str.maketrans({
            'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
            'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'У': 'Y', 'Х': 'X',
            'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y',
            'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's',
            'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I',
            'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
            'Υ': 'Y', 'Χ': 'X', 'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k',
            'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'y', 'χ': 'x',
        })
        skeleton = unicodedata.normalize('NFKC', value).translate(confusable).casefold()
        return skeleton.replace('rn', 'm').replace('cl', 'd').replace('vv', 'w')

    def _get_c(self, value):
        raw = value.encode('utf-8')
        status = ctypes.c_int32(0)
        buffer = ctypes.create_string_buffer(max(64, len(raw) * 8 + 1))
        n = self._skeleton(self._handle, 0, raw, len(raw), buffer, len(buffer), ctypes.byref(status))
        if n >= len(buffer):
            status.value = 0
            buffer = ctypes.create_string_buffer(n + 1)
            n = self._skeleton(self._handle, 0, raw, len(raw), buffer, len(buffer), ctypes.byref(status))
        if status.value > 0 or n < 0:
            raise RuntimeError(f'ICU skeleton failed (status {status.value}).')
        return buffer.raw[:n].decode('utf-8')

    def close(self):
        if getattr(self, '_handle', None):
            self._close(self._handle)
            self._handle = None


class PublicSuffix:
    """Offline PSL: tldextract packaged snapshot, or libpsl snapshot on Linux."""
    RESERVED = {'test', 'example', 'invalid'}  # local synthetic fixtures only

    def __init__(self):
        try:
            import tldextract
            self.extract = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True,
                                                 include_psl_private_domains=True, cache_dir=None)
            self.backend = 'tldextract (bundled PSL; private suffixes included)'
            self.lib = None
        except ImportError:
            libname = ctypes.util.find_library('psl')
            if not libname:
                raise RuntimeError('Domain parsing needs tldextract (or system libpsl on Linux).')
            self.lib = ctypes.CDLL(libname)
            self.lib.psl_builtin.restype = ctypes.c_void_p
            self.lib.psl_builtin.argtypes = []
            self.ctx = self.lib.psl_builtin()
            if not self.ctx:
                raise RuntimeError('No built-in public suffix snapshot.')
            self.lib.psl_registrable_domain.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
            self.lib.psl_registrable_domain.restype = ctypes.c_char_p
            self.lib.psl_is_public_suffix2.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
            self.lib.psl_is_public_suffix2.restype = ctypes.c_int
            self.backend = f'system libpsl ({libname}; private suffixes included)'

    def split(self, ascii_host):
        parts = ascii_host.split('.')
        if len(parts) < 2:
            return None, None, None, None
        if parts[-1] in self.RESERVED:
            return '.'.join(parts[-2:]), parts[-2], parts[-1], '.'.join(parts[:-2]) or None
        if self.lib is None:
            result = self.extract(ascii_host)
            if not result.domain or not result.suffix:
                return None, None, None, None
            return result.domain + '.' + result.suffix, result.domain, result.suffix, result.subdomain or None
        raw = self.lib.psl_registrable_domain(self.ctx, ascii_host.encode('ascii'))
        if not raw:
            return None, None, None, None
        registrable = raw.decode('ascii')
        label, _, suffix = registrable.partition('.')
        if not suffix or not self.lib.psl_is_public_suffix2(self.ctx, suffix.encode('ascii'), 7):
            return None, None, None, None
        sub = ascii_host[:-len(registrable)].rstrip('.') or None
        return registrable, label, suffix, sub


def script_names(label):
    """Diagnostic for relevant Latin/Greek/Cyrillic mixing, not full UTS39 script policy."""
    scripts = set()
    for char in label:
        if not char.isalpha():
            continue
        name = unicodedata.name(char, '')
        for script in ('LATIN', 'GREEK', 'CYRILLIC'):
            if name.startswith(script + ' '):
                scripts.add(script)
                break
    return sorted(scripts)


def distance(a, b):
    """RapidFuzz OSA (adjacent transpositions), or equivalent Python fallback."""
    try:
        from rapidfuzz.distance import OSA
        return OSA.distance(a, b)
    except ImportError:
        table = [list(range(len(b) + 1))]
        for i in range(1, len(a) + 1):
            row = [i] + [0] * len(b)
            for j in range(1, len(b) + 1):
                row[j] = min(table[i-1][j] + 1, row[j-1] + 1,
                             table[i-1][j-1] + (a[i-1] != b[j-1]))
                if i > 1 and j > 1 and a[i-1] == b[j-2] and a[i-2] == b[j-1]:
                    row[j] = min(row[j], table[i-2][j-2] + 1)
            table.append(row)
        return table[-1][-1]


def deletion_keys(value, limit=2):
    """SymSpell-style delete keys: cheap candidate generation, then exact OSA check."""
    keys = {value}
    frontier = {value}
    for _ in range(limit):
        frontier = {word[:i] + word[i + 1:]
                    for word in frontier for i in range(len(word))}
        keys.update(frontier)
    return keys


class DataStore:
    """Offline hash-based lookup for popularity and URL/domain blacklist data."""

    def __init__(self, data_dir, host_parser):
        self.data_dir = Path(data_dir)
        self.host = host_parser
        self.url_map = {}
        self.domain_map = {}
        self.tranco = {}
        self.source_updated = {}
        self.invalid_records = {}
        self._load()

    def _invalid(self, source, count=1):
        self.invalid_records[source] = self.invalid_records.get(source, 0) + count

    def _updated(self, path):
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()

    def _record(self, target, key, source, updated):
        if not key:
            return
        entries = target.setdefault(key, [])
        for item in entries:
            if item['source'] == source:
                if updated and (not item['updated'] or updated > item['updated']):
                    item['updated'] = updated
                return
        entries.append({'source': source, 'updated': updated})

    def _url_parts(self, value):
        try:
            parsed = urlsplit(value)
            if parsed.scheme.lower() not in {'http', 'https'} or not parsed.hostname:
                return None, None
            host = self.host(parsed.hostname)
            return self.canonical_url(parsed, host), host
        except (ParseError, ValueError, UnicodeError):
            return None, None

    @staticmethod
    def canonical_url(parsed, host):
        scheme = parsed.scheme.lower()
        port = parsed.port
        default_port = 443 if scheme == 'https' else 80
        netloc = f'[{host.ascii}]' if ':' in host.ascii else host.ascii
        if port is not None and port != default_port:
            netloc += f':{port}'
        path = parsed.path or '/'
        canonical = f'{scheme}://{netloc}{path}'
        if parsed.query:
            canonical += '?' + parsed.query
        return canonical

    def _add_url(self, value, source, updated):
        url_key, host = self._url_parts(value)
        if url_key is None:
            self._invalid(source)
            return
        self._record(self.url_map, url_key, source, updated)
        domain = host.registrable or host.ascii
        self._record(self.domain_map, domain, source, updated)

    def _load_tranco(self):
        path = self.data_dir / 'tranco.csv'
        if not path.is_file():
            raise FileNotFoundError(f'Missing required data file: {path}')
        updated = self._updated(path)
        with path.open(encoding='utf-8-sig', newline='') as file:
            for line_number, row in enumerate(csv.reader(file), 1):
                if not row:
                    self._invalid('tranco')
                    continue
                try:
                    rank = int(row[0])
                    domain = idna.encode(row[-1].strip(), uts46=True,
                                         std3_rules=True).decode('ascii').lower()
                    if rank < 1 or not domain or '.' not in domain:
                        raise ValueError('Invalid Tranco row')
                    if domain not in self.tranco or rank < self.tranco[domain]:
                        self.tranco[domain] = rank
                except (ValueError, UnicodeError, idna.IDNAError, IndexError):
                    self._invalid('tranco')
        self.source_updated['tranco'] = updated

    def _load_phishtank(self):
        path = self.data_dir / 'phishtank.csv'
        if not path.is_file():
            raise FileNotFoundError(f'Missing required data file: {path}')
        latest = None
        with path.open(encoding='utf-8-sig', newline='') as file:
            reader = csv.DictReader(file)
            if not reader.fieldnames or 'url' not in reader.fieldnames:
                raise ValueError('phishtank.csv needs a url column.')
            for row in reader:
                if (row.get('verified') or 'yes').lower() != 'yes' or (row.get('online') or 'yes').lower() != 'yes':
                    continue
                self._add_url(row.get('url', ''), 'phishtank', row.get('submission_time') or '')
                value = row.get('submission_time')
                if value:
                    try:
                        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
                        if latest is None or parsed > latest:
                            latest = parsed
                    except ValueError:
                        self._invalid('phishtank')
        self.source_updated['phishtank'] = (
            latest.astimezone(timezone.utc).isoformat() if latest else self._updated(path))

    def _load_openphish(self):
        path = self.data_dir / 'openphish.txt'
        if not path.is_file():
            raise FileNotFoundError(f'Missing required data file: {path}')
        updated = self._updated(path)
        with path.open(encoding='utf-8-sig') as file:
            for line in file:
                self._add_url(line.strip(), 'openphish', updated)
        self.source_updated['openphish'] = updated

    def _load_urlhaus(self):
        path = self.data_dir / 'urlhaus.csv'
        if not path.is_file():
            raise FileNotFoundError(f'Missing required data file: {path}')
        latest = None
        with path.open(encoding='utf-8-sig', newline='') as file:
            reader = csv.DictReader(file)
            if not reader.fieldnames or 'URL' not in reader.fieldnames:
                raise ValueError('urlhaus.csv needs a URL column.')
            for row in reader:
                if (row.get('URL_status') or 'online').lower() != 'online':
                    continue
                value = row.get('URL', '')
                self._add_url(value, 'urlhaus', row.get('Dateadded (UTC)', '') or '')
                date = row.get('Dateadded (UTC)')
                if date:
                    try:
                        parsed = datetime.strptime(date, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
                        if latest is None or parsed > latest:
                            latest = parsed
                    except ValueError:
                        self._invalid('urlhaus')
        self.source_updated['urlhaus'] = (
            latest.isoformat() if latest else self._updated(path))

    def _load(self):
        self._load_tranco()
        self._load_phishtank()
        self._load_openphish()
        self._load_urlhaus()

    def lookup_url(self, value):
        return self.url_map.get(value, [])

    def lookup_domain(self, value):
        return self.domain_map.get(value, [])

    def popularity(self, value):
        return self.tranco.get(value)

    def source_info(self):
        return [{'source': name, 'updated': value}
                for name, value in sorted(self.source_updated.items())]

    def data_quality(self):
        return dict(sorted(self.invalid_records.items()))


class Analyzer:
    def __init__(self, reference_file, data_dir=None):
        self.psl = PublicSuffix()
        self.skeleton = Skeleton()
        self.data = None
        try:
            config = json.loads(Path(reference_file).read_text(encoding='utf-8'))
            self.references = {}
            for item in config['domains']:
                value = item['domain']
                if not isinstance(value, str) or any(c in value for c in '/:@?#'):
                    raise ValueError('References must be bare registrable hostnames.')
                host = self.host(value)
                if host.ip or host.registrable != host.ascii:
                    raise ValueError(f'Reference is not a registrable domain: {value}')
                if host.ascii in self.references:
                    raise ValueError(f'Duplicate reference: {value}')
                label = idna.decode(host.label)
                self.references[host.ascii] = {
                    'domain': host.ascii, 'label': label,
                    'skeleton': self.skeleton.get(label), 'organization': str(item['organization'])}
            if not self.references:
                raise ValueError('Reference list is empty.')
            self.by_label = defaultdict(list)
            self.by_skeleton = defaultdict(list)
            self.by_delete = defaultdict(set)
            for ref in self.references.values():
                self.by_label[ref['label']].append(ref['domain'])
                self.by_skeleton[ref['skeleton']].append(ref['domain'])
                if len(ref['label']) >= 5:
                    for key in deletion_keys(ref['label']):
                        self.by_delete[key].add(ref['domain'])
            if data_dir is not None:
                self.data = DataStore(data_dir, self.host)
        except Exception:
            self.skeleton.close()
            raise

    def close(self):
        self.skeleton.close()

    def host(self, host):
        if not host:
            raise ParseError('Missing hostname.')
        host = host.removesuffix('.')
        if not host or '%' in host or host.endswith('.'):
            raise ParseError('Invalid or ambiguous hostname.')
        try:
            ip = ipaddress.ip_address(host)
            return HostInfo(str(ip), str(ip), None, None, None, None, True)
        except ValueError:
            pass
        try:
            ascii_host = idna.encode(host, uts46=True, std3_rules=True).decode('ascii').lower()
            unicode_host = idna.decode(ascii_host)
        except (idna.IDNAError, UnicodeError) as exc:
            raise ParseError('Hostname is not valid IDNA.') from exc
        reg, label, suffix, sub = self.psl.split(ascii_host)
        return HostInfo(ascii_host, unicode_host, reg, label, suffix, sub)

    def analyze(self, value):
        signals = []
        def add(code, level, description, reference=None, sources=None, details=None):
            key = (code, reference)
            if any((s['code'], s.get('reference')) == key for s in signals):
                return
            item = {'code': code, 'level': level, 'reason': description}
            if reference is not None:
                item['reference'] = reference
            if sources:
                item['sources'] = sources
            if details:
                item['details'] = details
            signals.append(item)

        try:
            if not isinstance(value, str) or not value.strip() or len(value) > 8192:
                raise ParseError('URL is empty or exceeds supported input size.')
            value = value.strip()
            if any(c.isspace() or unicodedata.category(c) in {'Cc', 'Cf'} for c in value) or '\\' in value:
                raise ParseError('URL contains whitespace, control characters or backslash.')
            # Do not fetch the URL; parsing only. Bare hostnames are accepted.
            has_scheme = bool(re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', value))
            parsed = urlsplit(value if has_scheme else 'https://' + value)
            if parsed.scheme.lower() not in {'http', 'https'}:
                raise ParseError('Only HTTP(S) URLs or bare hostnames are supported.')
            if not parsed.hostname:
                raise ParseError('Missing hostname.')
            port = parsed.port  # triggers validation
            h = self.host(parsed.hostname)
        except ParseError as exc:
            return {'status': 'invalid_input', 'reason': str(exc), 'signals': []}
        except (ValueError, UnicodeError):
            # Parser errors may embed the original input, so use a generic message.
            return {'status': 'invalid_input', 'reason': 'Invalid URL authority, port or encoding.', 'signals': []}

        if parsed.username is not None or parsed.password is not None:
            add('userinfo_present', 'review', 'URL contains embedded user information; verify the actual hostname.')
        if has_scheme and parsed.scheme.lower() == 'http':
            add('http_scheme', 'info', 'Connection is not HTTPS.')
        if port is not None and port != (443 if parsed.scheme.lower() == 'https' else 80):
            add('nondefault_port', 'info', 'URL uses a non-default port.')
        if h.ip:
            add('ip_host', 'review', 'URL points to a literal IP address rather than a domain.')
        else:
            if any(label.startswith('xn--') for label in h.ascii.split('.')):
                add('idn_punycode', 'info', 'Internationalized domain decoded; IDN alone is not malicious.')
            for label in h.unicode.split('.'):
                scripts = script_names(label)
                if len(scripts) > 1:
                    add('mixed_script', 'review', 'A hostname label mixes Latin, Greek or Cyrillic scripts.')
                skeleton = self.skeleton.get(label)
                if any(ord(char) > 127 for char in label) and skeleton.casefold() != label.casefold():
                    add('unicode_skeleton_change', 'review',
                        'Unicode characters change to a different visual skeleton; inspect the displayed hostname.',
                        details={'observed_label': label, 'unicode_skeleton': skeleton})
            if not h.registrable:
                add('unknown_registrable_domain', 'review', 'No verified registrable boundary in the offline suffix data.')
            if h.subdomain and len(h.subdomain.split('.')) >= 4:
                add('many_subdomain_levels', 'info', 'Hostname has several subdomain levels.')
        if len(value) > 200:
            add('long_url', 'info', 'URL is long; length alone does not imply fraud.')

        if self.data is not None:
            domain_key = h.registrable or h.ascii
            domain_hits = self.data.lookup_domain(domain_key)
            if domain_hits:
                add('blacklist_domain_match', 'info',
                    'Another URL on this domain occurs in an offline blacklist; this URL is not necessarily malicious.', sources=domain_hits)
            if has_scheme:
                url_key = self.data.canonical_url(parsed, h)
                url_hits = self.data.lookup_url(url_key)
                if url_hits:
                    add('blacklist_url_match', 'high',
                        'Exact normalized URL matches an offline blacklist.', sources=url_hits)
            rank = self.data.popularity(domain_key)
            if rank is not None:
                add('popular_domain', 'info',
                    f'Domain appears in Tranco at rank {rank}.',
                    sources=[{'source': 'tranco',
                              'updated': self.data.source_updated['tranco']}])

        exact_ref = h.registrable in self.references
        if h.label and not exact_ref:
            label = idna.decode(h.label)
            label_skeleton = self.skeleton.get(label)
            candidates = set(self.by_label.get(label, ()))
            candidates.update(self.by_skeleton.get(label_skeleton, ()))
            for key in deletion_keys(label):
                candidates.update(self.by_delete.get(key, ()))
            # Edge combinations are a separate pattern, not an edit-distance match.
            candidates.update(rd for rd, ref in self.references.items()
                              if len(ref['label']) >= 5 and
                              (label.startswith(ref['label']) or label.endswith(ref['label'])))
            if h.subdomain:
                sub_labels = h.subdomain.split('.')
                candidates.update(rd for rd in self.references
                                  if any(sub_labels[i:i+len(rd.split('.'))] == rd.split('.')
                                         for i in range(len(sub_labels))))
            for rd in sorted(candidates):
                ref = self.references[rd]
                ref_label = ref['label']
                if label == ref_label:
                    add('different_suffix', 'review', 'A protected domain label occurs under a different suffix.', rd)
                elif label_skeleton == ref['skeleton']:
                    add('visual_homograph', 'review', 'Domain label is visually confusable with a protected reference.', rd,
                        details={'observed_label': label, 'unicode_skeleton': label_skeleton,
                                 'reference_label': ref_label, 'reference_skeleton': ref['skeleton']})
                elif len(ref_label) >= 5 and (edit_distance := distance(label, ref_label)) <= (2 if len(ref_label) >= 9 else 1):
                    add('near_spelling', 'review', 'Domain label has a small spelling distance from a protected reference.', rd,
                        details={'observed_label': label, 'reference_label': ref_label,
                                 'edit_distance': edit_distance, 'algorithm': 'Optimal String Alignment'})
                elif len(ref_label) >= 5 and (label.startswith(ref_label) or label.endswith(ref_label)):
                    add('brand_combination', 'review', 'Protected label appears at an edge of another registrable label.', rd)
                # A protected domain string in the subdomain is not the registrable domain.
                if h.subdomain:
                    sub_labels = h.subdomain.split('.')
                    ref_labels = rd.split('.')
                    if any(sub_labels[i:i+len(ref_labels)] == ref_labels for i in range(len(sub_labels))):
                        add('protected_domain_in_subdomain', 'review', 'Protected domain appears in a subdomain, not as the registrable domain.', rd)

        review = any(item['level'] == 'review' for item in signals)
        high = any(item['level'] == 'high' for item in signals)
        risk_level = 'High Risk' if high else ('Suspicious' if review else 'No Signal')
        # Max per family prevents correlated signals (e.g. IDN + mixed script)
        # from being counted repeatedly. Scores are heuristic, not probabilities.
        weights = {'blacklist_url_match': ('reputation', 100),
                   'visual_homograph': ('brand', 55),
                   'near_spelling': ('brand', 45),
                   'different_suffix': ('brand', 45),
                   'brand_combination': ('brand', 45),
                   'protected_domain_in_subdomain': ('brand', 55),
                   'mixed_script': ('script', 20),
                   'userinfo_present': ('structure', 35),
                   'ip_host': ('structure', 35),
                   'unknown_registrable_domain': ('structure', 30)}
        family_scores = {}
        for signal in signals:
            if signal['code'] in weights:
                family, weight = weights[signal['code']]
                family_scores[family] = max(family_scores.get(family, 0), weight)
        risk_score = min(100, sum(family_scores.values()))
        return {
            'status': 'review_required' if (review or high) else 'no_review_signal_detected',
            'risk_level': risk_level,
            'host_ascii': h.ascii, 'host_unicode': h.unicode,
            'registrable_domain': h.registrable, 'registered_label': h.label,
            'public_suffix': h.suffix, 'subdomain': h.subdomain,
            'reference_match': exact_ref, 'signals': signals,
            'risk_score': risk_score, 'score_components': family_scores,
            'data_sources': self.data.source_info() if self.data is not None else [],
            'data_quality': self.data.data_quality() if self.data is not None else {},
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--references', type=Path,
                        default=Path(__file__).with_name('data') / 'protected_domains.json')
    parser.add_argument('--data-dir', type=Path,
                        default=Path(__file__).with_name('data'))
    parser.add_argument('--url', help='Inspect one local URL or hostname (no network).')
    parser.add_argument('--csv', type=Path, help='Inspect local CSV with a url column.')
    parser.add_argument('--output', type=Path, help='Write JSON Lines without original URL values.')
    args = parser.parse_args(argv)
    if (args.url is None) == (args.csv is None):
        parser.error('Specify exactly one of --url or --csv.')
    if args.csv and args.output and args.csv.resolve() == args.output.resolve():
        parser.error('Output must not overwrite the input CSV.')
    analyzer = Analyzer(args.references, args.data_dir)
    try:
        print(json.dumps({'unicode_backend': analyzer.skeleton.backend, 'psl_backend': analyzer.psl.backend}, ensure_ascii=False), file=sys.stderr)
        if args.url is not None:
            results = [analyzer.analyze(args.url)]
        else:
            with args.csv.open(encoding='utf-8-sig', newline='') as file:
                reader = csv.DictReader(file)
                if not reader.fieldnames or 'url' not in reader.fieldnames:
                    parser.error('CSV needs a url column.')
                results = [{'row': i, **analyzer.analyze(row.get('url'))} for i, row in enumerate(reader, 1)]
        if args.output is not None:
            with args.output.open('w', encoding='utf-8') as file:
                for result in results:
                    file.write(json.dumps(result, ensure_ascii=False) + '\n')
        else:
            print(json.dumps(results[0] if args.url is not None else results, ensure_ascii=False, indent=2))
    finally:
        analyzer.close()


if __name__ == '__main__':
    main()
