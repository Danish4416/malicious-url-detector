import re
import requests
from urllib.parse import urlparse

# ---- Reference lists ----
SHORTENERS = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly']
SUSPICIOUS_TLDS = ['tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'club', 'work']
URGENCY_WORDS = ['verify', 'urgent', 'suspend', 'confirm', 'update', 'secure', 'alert', 'limited', 'immediately']
SECURITY_WORDS = ['security', 'account', 'login', 'banking', 'password', 'signin', 'authenticate']
HACKED_TERMS = ['hacked', 'pwned', 'deface', 'owned', 'rooted']
SUSPICIOUS_EXTENSIONS = ['.exe', '.zip', '.php', '.scr', '.bat', '.js', '.jar']
KNOWN_BRANDS = ['paypal', 'apple', 'amazon', 'microsoft', 'google', 'facebook', 'netflix', 'bank']


def extract_lexical_features(url: str) -> dict:
    """Features derivable from the URL string alone — no network call."""
    parsed_raw = urlparse(url)  # NOT prepending scheme — matches original data's behavior
    parsed = urlparse(url if '://' in url else 'http://' + url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    query = parsed.query
    raw_netloc = parsed_raw.netloc  # empty if url has no scheme — intentional

    subdomain_count = domain.count('.') - 1 if domain.count('.') > 1 else 0
    raw_subdomain_count = raw_netloc.count('.') - 1 if raw_netloc.count('.') > 1 else 0
    is_ip = bool(re.match(r'^(\d{1,3}\.){3}\d{1,3}', raw_netloc.split(':')[0]))

    f = {
        'url_len': len(url),
        '@': url.count('@'),
        '?': url.count('?'),
        '-': url.count('-'),
        '.': url.count('.'),
        '#': url.count('#'),
        '%': url.count('%'),
        '+': url.count('+'),
        '$': url.count('$'),
        '!': url.count('!'),
        '*': url.count('*'),
        ',': url.count(','),
        '//': url.count('//'),
        'digits': sum(c.isdigit() for c in url),
        'abnormal_url': int(not (url.startswith('http://') or url.startswith('https://'))),
        'https': int(parsed.scheme == 'https'),
        'Shortining_Service': int(any(s in domain for s in SHORTENERS)),
        'having_ip_address': int(is_ip),
        'phish_urgency_words': sum(w in url.lower() for w in URGENCY_WORDS),
        'phish_security_words': sum(w in url.lower() for w in SECURITY_WORDS),
        'phish_brand_hijack': int(any(b in domain and not domain.startswith(b) for b in KNOWN_BRANDS)),
        'phish_multiple_subdomains': int(subdomain_count > 2),
        'phish_long_path': int(len(path) > 50),
        'phish_many_params': query.count('&') + (1 if query else 0),
        'phish_suspicious_tld': int(domain.split('.')[-1] in SUSPICIOUS_TLDS),
        'phish_adv_exact_brand_match': int(any(b == domain.split('.')[0] for b in KNOWN_BRANDS)),
        'phish_adv_brand_in_subdomain': int(any(b in domain.split('.')[0] for b in KNOWN_BRANDS) and subdomain_count > 0),
        'phish_adv_brand_in_path': int(any(b in path for b in KNOWN_BRANDS)),
        'phish_adv_hyphen_count': raw_netloc.count('-'),  # uses raw netloc, matches original data behavior
        'phish_adv_number_count': sum(c.isdigit() for c in raw_netloc),
        'phish_adv_suspicious_tld': int(raw_netloc.split('.')[-1] in SUSPICIOUS_TLDS) if raw_netloc else 0,
        'phish_adv_long_domain': int(len(raw_netloc) > 30),
        'phish_adv_many_subdomains': int(raw_subdomain_count > 3),
        'phish_adv_path_keywords': sum(w in path for w in URGENCY_WORDS + SECURITY_WORDS),
        'phish_adv_has_redirect': int('//' in path or 'redirect' in query.lower()),
        'phish_adv_many_params': int(query.count('&') > 3),
        'path_has_hacked_terms': int(any(t in path for t in HACKED_TERMS)),
        'suspicious_extension': int(any(path.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS)),
        'path_underscore_count': path.count('_'),
        'is_gov_edu': int(domain.endswith('.gov') or domain.endswith('.edu')),
    }
    return f


def extract_web_features(url: str, timeout: int = 4) -> dict:
    """Features requiring a live HTTP fetch. Falls back to safe defaults
    (matching training data's own pattern) if the URL is unreachable."""
    defaults = {
        'web_http_status': 0, 'web_is_live': 0, 'web_ext_ratio': 0.0,
        'web_unique_domains': 0, 'web_favicon': 0, 'web_csp': 0,
        'web_xframe': 0, 'web_hsts': 0, 'web_xcontent': 0,
        'web_security_score': 0, 'web_forms_count': 0,
        'web_password_fields': 0, 'web_hidden_inputs': 0,
        'web_has_login': 0, 'web_ssl_valid': 0,
    }
    try:
        target = url if '://' in url else 'http://' + url
        resp = requests.get(target, timeout=timeout, allow_redirects=True,
                             headers={'User-Agent': 'Mozilla/5.0'})
        headers = resp.headers
        html = resp.text.lower()

        security_headers = ['content-security-policy', 'x-frame-options',
                             'strict-transport-security', 'x-content-type-options']
        score = sum(h in headers for h in security_headers)

        return {
            'web_http_status': resp.status_code,
            'web_is_live': 1,
            'web_ext_ratio': 0.0,  # needs full link parsing — placeholder, see note below
            'web_unique_domains': 0,  # same — needs BeautifulSoup link extraction
            'web_favicon': int('favicon' in html),
            'web_csp': int('content-security-policy' in headers),
            'web_xframe': int('x-frame-options' in headers),
            'web_hsts': int('strict-transport-security' in headers),
            'web_xcontent': int('x-content-type-options' in headers),
            'web_security_score': score,
            'web_forms_count': html.count('<form'),
            'web_password_fields': html.count('type="password"'),
            'web_hidden_inputs': html.count('type="hidden"'),
            'web_has_login': int('login' in html or 'sign in' in html),
            'web_ssl_valid': int(target.startswith('https') and resp.url.startswith('https')),
        }
    except requests.RequestException:
        return defaults


def extract_all_features(url: str) -> dict:
    """Combines lexical + web features into the full 55-feature dict,
    matching the column order the model was trained on."""
    features = {}
    features.update(extract_lexical_features(url))
    features.update(extract_web_features(url))
    return features


COLUMN_ORDER = [
    'url_len', '@', '?', '-', '.', '#', '%', '+', '$', '!', '*', ',', '//',
    'digits', 'abnormal_url', 'https', 'Shortining_Service', 'having_ip_address',
    'web_http_status', 'web_is_live', 'web_ext_ratio', 'web_unique_domains',
    'web_favicon', 'web_csp', 'web_xframe', 'web_hsts', 'web_xcontent',
    'web_security_score', 'web_forms_count', 'web_password_fields',
    'web_hidden_inputs', 'web_has_login', 'web_ssl_valid',
    'phish_urgency_words', 'phish_security_words', 'phish_brand_hijack',
    'phish_multiple_subdomains', 'phish_long_path', 'phish_many_params',
    'phish_suspicious_tld', 'phish_adv_exact_brand_match',
    'phish_adv_brand_in_subdomain', 'phish_adv_brand_in_path',
    'phish_adv_hyphen_count', 'phish_adv_number_count',
    'phish_adv_suspicious_tld', 'phish_adv_long_domain',
    'phish_adv_many_subdomains', 'phish_adv_path_keywords',
    'phish_adv_has_redirect', 'phish_adv_many_params',
    'path_has_hacked_terms', 'suspicious_extension',
    'path_underscore_count', 'is_gov_edu',
]

if __name__ == "__main__":
    test_url = "http://garage-pirenne.be/index.php?option=com_test"
    result = extract_all_features(test_url)
    for k in COLUMN_ORDER:
        print(f"{k}: {result.get(k)}")
