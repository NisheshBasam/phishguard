"""Opt-in OpenPhish Community Feed retrieval and exact local URL matching."""
from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPException
from urllib.error import URLError
from urllib.request import Request, urlopen

from url_utils import canonical_full_url


FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
FEED_SOURCE = "OpenPhish Community Feed"
MAX_FEED_BYTES = 5_000_000
FEED_TIMEOUT_SECONDS = 8


@dataclass(frozen=True)
class FeedResult:
    status: str
    source: str
    retrieved_at: str | None
    urls: frozenset[str]
    error: str | None = None


def parse_feed_payload(payload):
    """Parse a complete UTF-8, newline-delimited feed or reject it explicitly."""
    text = payload.decode("utf-8")
    urls = set()
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            urls.add(canonical_full_url(line))
        except ValueError as exc:
            raise ValueError(f"Feed contains an invalid URL on line {line_number}.") from exc
    if not urls:
        raise ValueError("Feed response contained no valid URLs.")
    return frozenset(urls)


def fetch_feed():
    request = Request(FEED_URL, headers={"User-Agent": "PhishGuard student research project"})
    try:
        with urlopen(request, timeout=FEED_TIMEOUT_SECONDS) as response:
            payload = response.read(MAX_FEED_BYTES + 1)
        if len(payload) > MAX_FEED_BYTES:
            raise ValueError("Feed response exceeded the 5 MB size limit.")
        urls = parse_feed_payload(payload)
    except (URLError, TimeoutError, OSError, HTTPException) as exc:
        return FeedResult("unavailable", FEED_SOURCE, None, frozenset(),
                          f"Feed request failed: {exc}")
    except (UnicodeDecodeError, ValueError) as exc:
        return FeedResult("unavailable", FEED_SOURCE, None, frozenset(),
                          f"Feed response could not be used: {exc}")
    return FeedResult("available", FEED_SOURCE, datetime.now(timezone.utc).isoformat(),
                      urls)


def exact_feed_match(value, urls):
    """Match the complete canonical URL; never match a host or parent domain alone."""
    try:
        canonical = canonical_full_url(value)
    except ValueError:
        return False
    return canonical in urls
