"""URL-text baseline helpers retained for training and model explanations."""
import ipaddress
from urllib.parse import urlsplit

from url_utils import normalize_url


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
