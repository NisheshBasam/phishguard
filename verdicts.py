"""Transparent heuristic verdict rules; no combined probability is calculated."""


def determine_verdict(model_score, domain_findings, content_findings, feed_match):
    domain_codes = {finding.code for finding in domain_findings}
    content_codes = {finding.code for finding in content_findings}
    external_sensitive_form = (
        "external_form_destination" in content_codes
        and bool(content_codes.intersection({"password_form", "sensitive_request_with_urgency"}))
    )
    if feed_match or "run_dialog_paste" in content_codes:
        return "High risk", "A strong, specific threat signal was found."
    if ({"lookalike_domain", "brand_in_unrelated_host"} & domain_codes
            and "password_form" in content_codes):
        return "High risk", "A brand-lookalike hostname is combined with a password form."
    if (
        domain_codes.intersection({"lookalike_domain", "brand_in_unrelated_host",
                                   "claimed_brand_mismatch", "userinfo"})
        or content_codes.intersection({"content_brand_mismatch",
                                       "sensitive_request_with_urgency",
                                       "non_web_form_destination"})
        or external_sensitive_form
        or (model_score is not None and model_score >= 0.8)
    ):
        return "Suspicious", "One or more checks found evidence that deserves review."
    return "Inconclusive", "No strong signal was found; this is not a safety verdict."
