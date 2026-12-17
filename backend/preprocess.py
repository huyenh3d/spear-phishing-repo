"""Notebook text cleaning; DOM list conversion belongs to the API adapter."""
import re
import unicodedata
from urllib.parse import urlsplit


def normalize_urls(urls):
    """Keep HTTP(S) scheme + hostname, deduplicate in first-seen order.

    Model-input normalization only; never visits URLs or changes the raw payload.
    Unlike training preprocessing, paths, ports, queries and fragments are removed.
    """
    result = []
    seen = set()
    for href in urls:
        try:
            parsed = urlsplit(href.strip())
            scheme = parsed.scheme.lower()
            host = (parsed.hostname or '').lower().rstrip('.')
            if scheme not in ('http', 'https') or not host or any(c.isspace() for c in host):
                continue
            if ':' in host:
                host = f'[{host}]'
            normalized = f'{scheme}://{host}'
        except ValueError:
            continue
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result

URL_RE = re.compile(r'(?i)(?:https?://|www\.)[^\s<>]+')
EMAIL_RE = re.compile(r'[^\s<>@,;]+@[^\s<>@,;]+\.[^\s<>@,;]+')
DOMAIN_RE = re.compile(r'(?iu)\b[\w-]+(?:\.[\w-]+)*\.(?:example|invalid|test|localhost)\b|\bexample\.(?:com|net|org)\b')
FIELDS = [('FROM_NAME', 'from_name'), ('SENDER_EMAIL', 'sender_email'), ('TO', 'to'),
          ('SUBJECT', 'subject'), ('URLS', 'urls'), ('ATTACHMENTS', 'attachments'), ('BODY', 'body')]


def clean(value, mask=True):
    text = unicodedata.normalize('NFC', str(value))
    if mask:
        text = URL_RE.sub('[URL]', text)
        text = EMAIL_RE.sub('[EMAIL]', text)
        text = DOMAIN_RE.sub('[DOMAIN]', text)
    return ' '.join(text.split())


def serialize(row, mask_addresses=True, mask_metadata_addresses=False):
    parts = []
    for tag, key in FIELDS:
        mask = mask_addresses if key in ('subject', 'body') else mask_metadata_addresses
        value = clean(row[key], mask) if row[key] is not None else ''
        parts.append(f'[{tag}] ' + (value if value else '[EMPTY]'))
    return ' '.join(parts)
