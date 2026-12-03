"""PSL-backed hostname and brand-impersonation evidence."""
from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import idna
import tldextract

from url_utils import normalize_url


BRAND_REGISTRY_PATH = Path(__file__).with_name("brand_domains.json")
_extract = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


@dataclass(frozen=True)
class Brand:
    name: str
    domains: tuple[str, ...]
    aliases: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    code: str
    title: str
    detail: str


def load_brands(path=BRAND_REGISTRY_PATH):
    """Load the small, user-editable official-domain registry."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    brands = []
    for item in data["brands"]:
        domains = tuple(domain.encode("idna").decode("ascii").lower() for domain in item["domains"])
        brands.append(Brand(item["name"], domains, tuple(item.get("aliases", []))))
    return tuple(brands)


BRANDS = load_brands()


@dataclass(frozen=True)
class DomainInfo:
    url: str
    hostname: str
    unicode_hostname: str
    registrable_domain: str
    subdomain: str
    public_suffix: str
    is_ip: bool
    has_userinfo: bool


def _unicode_host(host):
    try:
        return idna.decode(host.encode("ascii"))
    except (UnicodeError, UnicodeEncodeError):
        return host


def parse_domain(value):
    normalized = normalize_url(value)
    parts = urlsplit("https://" + normalized)
    hostname = (parts.hostname or "").rstrip(".").lower()
    try:
        ipaddress.ip_address(hostname)
        return DomainInfo(normalized, hostname, hostname, hostname, "", "", True,
                          parts.username is not None)
    except ValueError:
        pass

    extracted = _extract(hostname)
    registered = extracted.top_domain_under_public_suffix or hostname
    return DomainInfo(
        normalized,
        hostname,
        _unicode_host(hostname),
        registered,
        extracted.subdomain,
        extracted.suffix,
        False,
        parts.username is not None,
    )


def _is_domain_or_subdomain(hostname, domain):
    return hostname == domain or hostname.endswith("." + domain)


def _edit_distance_at_most_one(left, right):
    if abs(len(left) - len(right)) > 1:
        return False
    if left == right:
        return True
    if len(left) == len(right):
        return sum(a != b for a, b in zip(left, right)) <= 1
    short, long = sorted((left, right), key=len)
    i = j = differences = 0
    while i < len(short) and j < len(long):
        if short[i] == long[j]:
            i += 1
            j += 1
        else:
            differences += 1
            j += 1
            if differences > 1:
                return False
    return True


def analyze_domain(value, claimed_brand=None):
    info = parse_domain(value)
    findings = []
    if info.is_ip:
        findings.append(Finding("ip_host", "The host is an IP address",
                                "IP-address hosts can be legitimate, but provide less brand context."))
    if info.has_userinfo:
        findings.append(Finding("userinfo", "The URL contains user information before @",
                                "This can make the text before @ look like the destination host; verify the actual hostname."))

    host_labels = info.hostname.split(".")
    registered_label = info.registrable_domain.split(".")[0]
    for brand in BRANDS:
        official = any(_is_domain_or_subdomain(info.hostname, domain) for domain in brand.domains)
        if official:
            continue
        tokens = {alias.lower() for alias in brand.aliases}
        domain_tokens = [re.sub(r"[^a-z0-9]", "", label) for label in host_labels]
        brand_token = next(
            (token for token in tokens if any(token in label for label in domain_tokens)),
            None,
        )
        if brand_token:
            findings.append(Finding(
                "brand_in_unrelated_host",
                f"{brand.name} appears in an unrelated hostname",
                f"The hostname contains “{brand_token}”, but its registrable domain is {info.registrable_domain}, "
                f"not one of the registered {brand.name} domains.",
            ))
        else:
            for domain in brand.domains:
                official_label = domain.split(".")[0]
                if _edit_distance_at_most_one(registered_label, official_label) and registered_label != official_label:
                    findings.append(Finding(
                        "lookalike_domain",
                        f"The registrable domain resembles {brand.name}",
                        f"{info.registrable_domain} differs from the registered domain {domain} by one character. "
                        "Similarity is a clue, not proof of impersonation.",
                    ))
                    break

    if claimed_brand:
        brand = next((item for item in BRANDS if item.name == claimed_brand), None)
        if brand and not any(_is_domain_or_subdomain(info.hostname, domain) for domain in brand.domains):
            findings.append(Finding(
                "claimed_brand_mismatch",
                f"The hostname does not match the claimed {brand.name} domains",
                f"The hostname is {info.hostname}; registered {brand.name} domains are "
                f"{', '.join(brand.domains)}. A mismatch needs context and is not proof by itself.",
            ))

    return info, findings


def registrable_domain_group(value):
    """Grouping key for host-separated training splits, including private PSL suffixes."""
    return parse_domain(value).registrable_domain
