"""URL-only phishing baseline. No URLs are visited or resolved."""
from urllib.parse import urlsplit, urlunsplit
import ipaddress


def normalize_url(value):
    text = str(value).strip()
    if not text or len(text) > 8192 or any(c.isspace() for c in text):
        raise ValueError("Enter a URL without spaces, up to 8,192 characters.")
    if text.startswith('//'):
        text = 'https:' + text
    elif '://' not in text:
        text = 'https://' + text
    try:
        parts = urlsplit(text)
        host = parts.hostname
        if parts.scheme.lower() not in ('http', 'https') or not host or '.' not in host:
            raise ValueError('Enter a web address such as example.com/path.')
        _ = parts.port
    except ValueError as exc:
        raise ValueError('Enter a valid HTTP or HTTPS web address.') from exc
    # Remove the scheme so its absence in this historical dataset is not a shortcut.
    # Keep path/query case; lowercasing those can change the URL meaning.
    host = host.lower().rstrip('.')
    authority = ('[' + host + ']') if ':' in host else host
    if parts.port is not None:
        authority += ':' + str(parts.port)
    if parts.username is not None:
        auth = parts.username
        if parts.password is not None:
            auth += ':' + parts.password
        authority = auth + '@' + authority
    path = parts.path or '/'
    return urlunsplit(('', authority, path, parts.query, parts.fragment))[2:]


def hostname_group(url):
    host = urlsplit('https://' + url).hostname.lower().rstrip('.')
    return host[4:] if host.startswith('www.') else host


def url_patterns(url):
    """Readable observations, separate from the learned model's explanation."""
    parts = urlsplit('https://' + url)
    observations = []
    try:
        ipaddress.ip_address(parts.hostname)
        observations.append('The host is an IP address.')
    except ValueError:
        pass
    if parts.username is not None:
        observations.append('The URL includes user information before an @ sign.')
    if len(url) > 100:
        observations.append('The URL is over 100 characters long.')
    if 'xn--' in parts.hostname:
        observations.append('The host uses punycode for an internationalized domain.')
    if '%' in url:
        observations.append('The URL includes percent-encoded characters.')
    if not observations:
        observations.append('No listed structural patterns were found.')
    return observations


def contributions(pipeline, url, count=6):
    """Actual signed contributions to the linear model's phishing log-odds."""
    vectorizer = pipeline.named_steps['tfidf']
    classifier = pipeline.named_steps['classifier']
    row = vectorizer.transform([url])
    weights = classifier.coef_[0]
    names = vectorizer.get_feature_names_out()
    items = [(str(names[i]), float(v * weights[i])) for i, v in zip(row.indices, row.data)]
    positive = sorted((x for x in items if x[1] > 0), key=lambda x: -x[1])[:count]
    negative = sorted((x for x in items if x[1] < 0), key=lambda x: x[1])[:count]
    return positive, negative
