# PhishGuard

PhishGuard is a small, explainable phishing-analysis learning project designed to run on a student laptop or Streamlit Community Cloud. It combines a historical URL-text classifier with domain/brand checks, optional user-supplied page content, and an opt-in threat-feed lookup. It makes no claim that a URL is safe.

## Run locally or on Streamlit Community Cloud

Use Python 3.11 or newer:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

For Streamlit Community Cloud, deploy this repository and select `app.py` as the entry point. The saved model and small brand registry are included; no API key, GPU, paid service, or pretrained language model is required. Streamlit upload size is capped at 1 MB by `.streamlit/config.toml`; page analysis itself accepts at most 200 KB.

## What the checks do

- **URL text model:** the included character TF-IDF + logistic regression model is preserved. Its score is uncalibrated and shown separately from heuristic findings. The app preserves signed character-fragment contributions. A score of 80% or higher is one suspicion signal; any lower score is not a clearance.
- **Domain analysis:** `url_utils.py` is shared by training and inference. Hostnames are normalized to IDNA ASCII. `tldextract` uses its packaged Public Suffix List snapshot, including private hosting suffixes, without downloading a list at runtime. Training splits by registrable domain to keep sibling subdomains together. Keep `tldextract` updated to refresh its bundled suffix snapshot.
- **Brand impersonation:** `brand_domains.json` is a small, editable registry of brand names, aliases, and official domains. A domain or its true subdomain is recognized with an exact DNS-boundary comparison; for example, `netflix.com.attacker.test` is not a Netflix domain. The checks look for brand names in unrelated hostnames, one-character domain lookalikes, user-information tricks, and optional user-selected brand claims. A mismatch is evidence for review, not proof. Even an official or popular hostname is not automatically trusted.
- **Optional page content:** users can paste visible text or upload HTML. The parser does not render HTML or execute JavaScript. It considers brand sign-in claims, password/payment fields, urgency combinations, external form destinations, relative form actions, HTML base URLs, and Run-dialog/paste verification instructions. Content is limited to 200 KB and is explicitly treated as unverified user input—not content fetched from the URL.
- **Optional threat feed:** the OpenPhish Community Feed is disabled by default. Its official feed page documents a text feed updated every 12 hours: [Phishing Feeds](https://openphish.com/phishing_feeds.html). When enabled and authorized, the app downloads the public feed independently and compares locally against the exact canonical full URL. It never submits the entered URL to OpenPhish. Responses are cached for 12 hours, limited to 5 MB, and fetched with an 8-second timeout. Retrieval time, source, failure, and exact-match/no-match state are shown. A no-match is not a safety signal.

### OpenPhish terms

The documented Community Feed endpoint used here is:

`https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt`

Using the feed accepts [OpenPhish's Terms of Use](https://www.openphish.com/terms.html). The terms allow academic, independent, or personal research, but explicitly restrict use for detection, automation, product development, and related functions without prior written consent. Consequently, the app does not fetch the feed unless the user both opts in and confirms they have prior written consent for this use. Read the current terms before each use. The acknowledgement is not legal advice or a substitute for obtaining consent. If you do not have the required permission, leave the feed unchecked.

## Verdicts and limitations

The app reports **High risk**, **Suspicious**, or **Inconclusive**, not a combined phishing probability:

- **High risk:** an exact full-URL feed match; Run-dialog/paste instructions; or a recognized lookalike/brand-in-host combined with a password form.
- **Suspicious:** a domain impersonation/userinfo/claimed-brand mismatch, selected page-content cues, or baseline score at least 80%.
- **Inconclusive:** none of those signals. It does not mean safe.

These are documented, hand-written evidence rules, not a statistically validated ensemble. Many legitimate pages can request credentials, use third-party forms, mention brands, or run on hosting platforms; the context and findings are shown so a user can assess them. Phishing pages can evade every check. The app does not resolve DNS, follow redirects, browse websites, execute scripts, or verify pasted/uploaded content. It sends no submitted URL to a reputation service.

## Training and baseline evaluation

The included model was trained using labels `good` (legitimate) and `bad` (phishing). Retraining is optional:

```bash
python train.py --data /path/to/archive.zip
```

The archive must contain one CSV with `URL` and `Label` columns. The training data is not redistributed here; review its source license and attribution before use. `train.py` and inference call the same URL normalization. Training now splits on registrable domains using the packaged Public Suffix List and writes a new baseline model and metrics into `artifacts/`.

The existing `artifacts/metrics.json` and `RESULTS.md` are **historical URL-only baseline results**, not measurements of the upgraded layered detector. They came from the original dataset and original host-grouped split. The new rules have not been independently evaluated for accuracy, precision, or recall.

## Tests

Run the focused synthetic tests without network access:

```bash
python -m unittest discover -s tests -v
```

Tests use reserved example/test domains and local HTML fixtures. They cover legitimate brand subdomains, deceptive domain boundaries, typosquatting, IDNs, private hosting suffixes, benign brand mentions, suspicious login forms, deceptive verification instructions, feed failures, and exact full-URL matching.

## Files

- `app.py`: Streamlit interface and evidence presentation.
- `url_utils.py`: shared URL normalization and exact-match canonicalization.
- `domain_analysis.py`: PSL-backed domain parsing and brand evidence.
- `content_analysis.py`: bounded, non-executing HTML/text inspection.
- `threat_feed.py`: opt-in public feed retrieval and local comparison.
- `verdicts.py`: explicit heuristic verdict thresholds.
- `brand_domains.json`: editable official-brand registry.
- `core.py`: original model helpers and character-fragment contributions.
- `train.py`: training, registrable-domain split, and baseline evaluation.
- `artifacts/model.joblib`: original URL-text baseline model.
- `artifacts/metrics.json`: original historical baseline metrics.
