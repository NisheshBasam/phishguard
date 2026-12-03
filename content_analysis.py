"""Non-executing analysis of user-pasted text or saved HTML."""
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit

from domain_analysis import BRANDS, Finding, parse_domain
from url_utils import canonical_full_url


MAX_CONTENT_BYTES = 200_000
_SKIP_TAGS = {"head", "script", "style", "noscript", "svg"}
_VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input",
              "link", "meta", "param", "source", "track", "wbr"}
_URGENCY = re.compile(r"\b(urgent(?:ly)?|immediately|suspended|will be (?:closed|locked)|within \d+\s*(?:hours?|minutes?)|verify now|act now)\b", re.I)
_CREDENTIAL_OR_PAYMENT = re.compile(r"\b(password|passcode|credit card|card number|billing|payment|security code|cvc|cvv)\b", re.I)
_RUN = re.compile(r"\b(run dialog|open run|press (?:the )?(?:windows? key|win)\s*\+\s*r|windows?\s*\+\s*r|win\s*\+\s*r)\b", re.I)
_PASTE = re.compile(r"\b(paste|ctrl\s*\+\s*v|control\s*\+\s*v)\b", re.I)


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text = []
        self.forms = []
        self.base_href = None
        self._skip = []
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "base" and attrs.get("href") and self.base_href is None:
            self.base_href = attrs["href"]
        if (tag in _SKIP_TAGS or "hidden" in attrs or attrs.get("aria-hidden") == "true"):
            if tag not in _VOID_TAGS:
                self._skip.append(tag)
            return
        if self._skip:
            return
        if tag == "form":
            self._current_form = {"action": attrs.get("action", ""), "password": False, "payment": False}
            self.forms.append(self._current_form)
        elif tag in {"input", "textarea"} and self._current_form is not None:
            field_type = (attrs.get("type") or "").lower()
            field_description = " ".join((attrs.get("name", ""), attrs.get("id", ""),
                                          attrs.get("placeholder", ""), field_type))
            if field_type == "password":
                self._current_form["password"] = True
            if re.search(r"\b(card|payment|billing|cvc|cvv)\b", field_description, re.I):
                self._current_form["payment"] = True

    def handle_endtag(self, tag):
        if self._skip:
            if tag in self._skip:
                self._skip.pop()
            return
        if tag == "form":
            self._current_form = None

    def handle_data(self, data):
        if not self._skip:
            self.text.append(data)


def _claimed_brands(text):
    claims = []
    for brand in BRANDS:
        names = [brand.name, *brand.aliases]
        for name in sorted(set(names), key=len, reverse=True):
            escaped = re.escape(name)
            patterns = (
                rf"\b(?:sign\s*in|log\s*in|login|sign-in|log-in)\s+(?:to|with)\s+{escaped}\b",
                rf"\b{escaped}\s+(?:sign\s*in|log\s*in|login|sign-in|log-in)\b",
                rf"\b(?:your|my)\s+{escaped}\s+account\b",
            )
            if any(re.search(pattern, text, re.I) for pattern in patterns):
                claims.append(brand)
                break
    return claims


def analyze_content(content, page_url, content_type="text"):
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_CONTENT_BYTES:
        raise ValueError("Page content is too large; the limit is 200 KB.")

    page_url = canonical_full_url(page_url)
    findings = []
    forms = []
    base_url = page_url
    if content_type == "html":
        parser = _PageParser()
        parser.feed(content)
        parser.close()
        text = " ".join(part.strip() for part in parser.text if part.strip())
        forms = parser.forms
        if parser.base_href:
            base_url = urljoin(page_url, parser.base_href)
    elif content_type == "text":
        text = content
    else:
        raise ValueError("Content type must be 'text' or 'html'.")

    claims = _claimed_brands(text)
    page_domain = parse_domain(page_url)
    claim_mismatches = []
    for brand in claims:
        if not any(page_domain.hostname == domain or page_domain.hostname.endswith("." + domain)
                   for domain in brand.domains):
            claim_mismatches.append(brand.name)
    for name in claim_mismatches:
        findings.append(Finding(
            "content_brand_mismatch",
            f"Page text presents itself as a {name} sign-in, but the submitted hostname is different",
            "A brand mismatch is contextual evidence, not proof; this content was supplied by the user and was not fetched from the URL.",
        ))

    has_urgency = bool(_URGENCY.search(text))
    asks_sensitive = bool(_CREDENTIAL_OR_PAYMENT.search(text)) or any(
        form["password"] or form["payment"] for form in forms
    )
    if asks_sensitive and has_urgency:
        findings.append(Finding(
            "sensitive_request_with_urgency",
            "Sensitive information appears alongside urgent language",
            "The supplied page text or form requests credentials/payment and includes urgency cues.",
        ))

    if _RUN.search(text) and _PASTE.search(text):
        findings.append(Finding(
            "run_dialog_paste",
            "The page instructs visitors to paste text through the Run dialog",
            "This deceptive verification pattern can lead users to execute commands. Do not follow the instructions.",
        ))

    for index, form in enumerate(forms, 1):
        action_url = urljoin(base_url, form["action"] or page_url)
        parts = urlsplit(action_url)
        try:
            action_domain = parse_domain(action_url) if parts.scheme in {"http", "https"} and parts.hostname else None
        except ValueError:
            action_domain = None
        if form["password"]:
            findings.append(Finding(
                "password_form",
                f"Form {index} contains a password field",
                "Password fields are common on legitimate sites too; verify the page identity and form destination.",
            ))
        if action_domain and action_domain.registrable_domain != page_domain.registrable_domain:
            port = f":{parts.port}" if parts.port is not None else ""
            findings.append(Finding(
                "external_form_destination",
                f"Form {index} submits to a different registrable domain",
                f"Resolved destination: {parts.scheme}://{action_domain.hostname}{port}{parts.path}. "
                "Relative form actions and the HTML base URL were applied.",
            ))
        if parts.scheme not in {"http", "https"}:
            findings.append(Finding(
                "non_web_form_destination",
                f"Form {index} has a non-HTTP form destination",
                "The form action does not resolve to an HTTP or HTTPS web URL.",
            ))

    if not findings:
        findings.append(Finding(
            "no_content_flags",
            "No listed page-content patterns were found",
            "This does not establish that the page or URL is safe.",
        ))
    return {
        "text": text,
        "claims": [brand.name for brand in claims],
        "findings": findings,
        "form_count": len(forms),
        "supplied_unverified": True,
    }
