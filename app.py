"""Run with: streamlit run app.py"""
import json
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

from content_analysis import MAX_CONTENT_BYTES, analyze_content
from core import contributions, url_patterns
from domain_analysis import BRANDS, analyze_domain
from threat_feed import FEED_SOURCE, exact_feed_match, fetch_feed
from url_utils import canonical_full_url, normalize_url
from verdicts import determine_verdict


ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="PhishGuard", page_icon="🔎", layout="centered")
st.title("🔎 PhishGuard")
st.write("An explainable, layered phishing-analysis learning project.")
st.caption("No submitted website is visited. A low model score or an unlisted URL does not mean safe.")


@st.cache_resource
def load_model():
    return joblib.load(ROOT / "artifacts" / "model.joblib")


@st.cache_data(ttl=12 * 60 * 60, show_spinner=False)
def cached_feed():
    return fetch_feed()


model_path = ROOT / "artifacts" / "model.joblib"
model = load_model() if model_path.exists() else None
if model is None:
    st.warning("The baseline model file is unavailable. Domain and page-content checks remain usable.")

brand_options = ["Not specified"] + [brand.name for brand in BRANDS]
with st.form("analysis"):
    value = st.text_input("Web address", placeholder="example.com/account/login", max_chars=8192)
    claimed_brand = st.selectbox("Does the page claim to represent a known brand?", brand_options)
    st.markdown("#### Optional page content")
    st.caption("Paste visible text or upload saved HTML. It is user-supplied and is not verified against the URL.")
    content_kind = st.radio("Pasted content is", ["Visible text", "Saved HTML"], horizontal=True)
    pasted_content = st.text_area("Paste page text or HTML", max_chars=MAX_CONTENT_BYTES, height=140)
    uploaded_html = st.file_uploader("Or upload saved HTML", type=["html", "htm"])
    st.markdown("#### Optional OpenPhish Community Feed")
    check_feed = st.checkbox("Check the Community Feed (disabled unless selected)")
    feed_authorized = st.checkbox(
        "I have prior written consent to use the feed for this detection project, under its current terms."
    )
    submitted = st.form_submit_button("Analyze")

if submitted:
    try:
        normalized_url = normalize_url(value)
        submitted_url = canonical_full_url(value)
    except ValueError as exc:
        st.error(str(exc))
        st.stop()

    domain_info, domain_findings = analyze_domain(
        normalized_url, None if claimed_brand == "Not specified" else claimed_brand
    )
    model_score = None
    if model is not None:
        model_score = float(model.predict_proba([normalized_url])[0, 1])

    content_result = None
    supplied_content = pasted_content
    content_type = "text" if content_kind == "Visible text" else "html"
    if uploaded_html is not None:
        if uploaded_html.size > MAX_CONTENT_BYTES:
            st.error("Uploaded HTML is too large; the limit is 200 KB.")
            st.stop()
        try:
            supplied_content = uploaded_html.getvalue().decode("utf-8")
        except UnicodeDecodeError:
            st.error("Uploaded HTML must be UTF-8 encoded.")
            st.stop()
        content_type = "html"
    if supplied_content.strip():
        try:
            content_result = analyze_content(supplied_content, submitted_url, content_type)
        except (UnicodeError, ValueError) as exc:
            st.error(f"Could not analyze the supplied page content: {exc}")
            st.stop()

    feed_result = None
    feed_match = False
    feed_not_checked_reason = None
    if check_feed and feed_authorized:
        with st.spinner("Retrieving the public feed independently of your URL..."):
            feed_result = cached_feed()
        if feed_result.status == "available":
            feed_match = exact_feed_match(submitted_url, feed_result.urls)
    elif check_feed:
        feed_not_checked_reason = "Not checked: prior written authorization was not confirmed."
    else:
        feed_not_checked_reason = "Not checked: optional feed lookup is disabled."

    content_findings = content_result["findings"] if content_result else []
    verdict, verdict_detail = determine_verdict(
        model_score, domain_findings, content_findings, feed_match
    )
    if verdict == "High risk":
        st.error(f"## {verdict}\n\n{verdict_detail}")
    elif verdict == "Suspicious":
        st.warning(f"## {verdict}\n\n{verdict_detail}")
    else:
        st.info(f"## {verdict}\n\n{verdict_detail}")
    st.caption("This is an evidence-based heuristic verdict, not a combined phishing probability.")

    st.subheader("URL and domain")
    st.write(f"**Hostname:** `{domain_info.hostname}`")
    st.write(f"**Internationalized display:** `{domain_info.unicode_hostname}`")
    st.write(f"**Registrable domain:** `{domain_info.registrable_domain}`")
    st.write(f"**Subdomain:** `{domain_info.subdomain or '(none)'}`")
    if domain_findings:
        for finding in domain_findings:
            st.markdown(f"- **{finding.title}.** {finding.detail}")
    else:
        st.write("No listed impersonation pattern was found. This is not a trust signal.")
    st.caption(
        "Official-domain matches include subdomains by exact DNS boundary, but hosting on a popular or official "
        "domain does not make every page trustworthy. Brand registry: brand_domains.json."
    )
    with st.expander("Other URL observations"):
        st.caption("Structural observations are independent of the model and can occur on legitimate URLs.")
        for observation in url_patterns(normalized_url):
            st.write(f"- {observation}")

    st.subheader("Baseline URL-text model")
    if model_score is None:
        st.write("Not available: the bundled baseline model is missing.")
    else:
        st.metric("Original model phishing score", f"{model_score:.1%}")
        st.caption(
            "Uncalibrated model score only—not a verified probability. Scores at or above 80% count as one "
            "suspicion signal; lower scores never clear a URL."
        )
        positive, negative = contributions(model, normalized_url)
        st.write(
            "Character-fragment contributions are signed changes to the model's phishing log-odds. "
            "Overlapping fragments are correlated learned associations, not proof."
        )
        rows = [
            {"Fragment": fragment, "Direction": direction, "Contribution": round(weight, 4)}
            for direction, items in (("Toward phishing", positive), ("Toward legitimate", negative))
            for fragment, weight in items
        ]
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True)
        else:
            st.write("No known character fragments matched; the model uses its intercept.")

    st.subheader("Page-content analysis")
    if content_result is None:
        st.write("Not performed: no page content was supplied.")
    else:
        st.warning(
            "Analyzed only the content you supplied. It has not been verified against the submitted URL, "
            "and HTML was parsed without rendering or executing JavaScript."
        )
        st.write(f"**Claimed sign-in brands detected:** {', '.join(content_result['claims']) or 'none'}")
        for finding in content_result["findings"]:
            st.markdown(f"- **{finding.title}.** {finding.detail}")

    st.subheader("Threat intelligence")
    if feed_result is None:
        st.write(feed_not_checked_reason)
    elif feed_result.status != "available":
        st.error(f"{FEED_SOURCE} unavailable: {feed_result.error}")
        st.caption("A feed failure is not a clean result; the rest of the analysis remains available.")
    else:
        st.write(f"**Source:** {feed_result.source}")
        st.write(f"**Retrieved:** {feed_result.retrieved_at}")
        if feed_match:
            st.error("Exact full-URL match found in the feed.")
        else:
            st.write("Not listed in this feed snapshot. Not listed does not mean safe.")
        st.caption("Matching is local and exact across the full canonical URL; shared domains are not blocked.")

    unavailable = []
    if content_result is None:
        unavailable.append("page-content analysis not performed")
    if feed_result is None:
        unavailable.append("threat-feed lookup not performed")
    elif feed_result.status != "available":
        unavailable.append("threat-feed lookup unavailable")
    if unavailable:
        st.subheader("Unavailable or not performed")
        for item in unavailable:
            st.write(f"- {item}")

st.caption(
    "PhishGuard is a student learning prototype. It cannot verify safety, and its checks can miss threats or "
    "flag legitimate pages."
)
with st.expander("Historical baseline evaluation"):
    st.warning(
        "These are results from the historical URL-only model on its original held-out dataset. "
        "They are not performance measurements of the upgraded layered detector."
    )
    metrics_path = ROOT / "artifacts" / "metrics.json"
    if metrics_path.exists():
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        st.write(f"Original test set: {metrics['test_rows']:,} URLs; original threshold: 0.5.")
        left, right = st.columns(2)
        left.metric("Baseline phishing recall", f"{metrics['classification_report']['phishing']['recall']:.1%}")
        right.metric("Baseline legitimate URL false-positive rate", f"{metrics['false_positive_rate']:.1%}")
        st.write("Baseline confusion matrix:")
        st.dataframe(
            pd.DataFrame(
                metrics["confusion_matrix"],
                index=["Actual legitimate", "Actual phishing"],
                columns=["Predicted legitimate", "Predicted phishing"],
            )
        )
        for limitation in metrics["limitations"]:
            st.write(f"- {limitation}")
