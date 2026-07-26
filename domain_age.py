"""
domain_age.py
Checks how long a domain has been registered, using WHOIS data.

Why this matters: phishing/malware domains are overwhelmingly registered
very recently (often within days or weeks of an attack), while legitimate
sites have usually existed for months or years. This is one of the
strongest, most reliable signals used in real-world phishing detection
systems (alongside domain reputation and crawl history) — and it's
information your trained model has no access to, since it only ever
sees the URL text and structure, never registration history.

Requires: pip install python-whois --break-system-packages
"""

from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False


def get_registrable_domain(url: str) -> str:
    full = url if '://' in url else 'http://' + url
    netloc = urlparse(full).netloc.lower().split(':')[0]
    if netloc.startswith('www.'):
        netloc = netloc[4:]
    return netloc


def get_domain_age_days(url: str, timeout: int = 5) -> int | None:
    """Returns domain age in days, or None if lookup fails/unavailable.
    WHOIS data is notoriously inconsistent across registrars — creation_date
    can come back as a single datetime, a list of datetimes, or missing
    entirely (common for privacy-protected or some ccTLD domains)."""
    if not WHOIS_AVAILABLE:
        return None

    domain = get_registrable_domain(url)
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date

        # WHOIS libraries often return a list if multiple records exist
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date is None:
            return None

        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)

        age = (datetime.now(timezone.utc) - creation_date).days
        return max(age, 0)

    except Exception:
        # WHOIS lookups fail often in practice: rate limits, unsupported
        # TLDs, privacy protection, network issues. Fail safe = unknown,
        # not an assumption either way.
        return None


def domain_age_trust_level(age_days: int | None) -> str:
    """Buckets age into a plain-English trust signal."""
    if age_days is None:
        return "unknown"
    if age_days < 30:
        return "very_new"      # strong risk signal
    if age_days < 180:
        return "new"           # mild caution
    if age_days < 365:
        return "established"
    return "old"                # strong trust signal
