

def generate_explanation(features: dict) -> dict:
    """Returns a dict of category -> list of plain-English messages
    for every red flag that triggered on this URL."""

    phishing_signals = []
    structural_flags = []
    defacement_signals = []
    live_site_checks = []

    # --- Phishing signals ---
    if features.get('phish_urgency_words', 0) > 0:
        phishing_signals.append("Contains urgent language often used to pressure visitors (e.g. 'verify now', 'act immediately')")
    if features.get('phish_security_words', 0) > 0:
        phishing_signals.append("Mentions security or login-related words commonly used on fake login pages")
    if features.get('phish_brand_hijack', 0) == 1 or features.get('phish_adv_brand_in_subdomain', 0) == 1:
        phishing_signals.append("A well-known brand name appears where it shouldn't (not the real company's website)")
    if features.get('phish_adv_exact_brand_match', 0) == 1:
        phishing_signals.append("Web address closely copies a known brand's name")
    if features.get('phish_adv_brand_in_path', 0) == 1:
        phishing_signals.append("Brand name found inside the page path, not the actual website name")
    if features.get('phish_adv_has_redirect', 0) == 1:
        phishing_signals.append("Link appears to redirect visitors somewhere else")
    if features.get('phish_adv_path_keywords', 0) > 0:
        phishing_signals.append("Page path contains wording often seen in scam pages")

    # --- Structural red flags ---
    if features.get('abnormal_url', 0) == 1:
        structural_flags.append("Web address is missing the standard web:// format")
    if features.get('https', 1) == 0:
        structural_flags.append("Connection is not secure (no HTTPS)")
    if features.get('Shortining_Service', 0) == 1:
        structural_flags.append("Uses a link-shortening service, which can hide the real destination")
    if features.get('having_ip_address', 0) == 1:
        structural_flags.append("Uses a raw numeric address instead of a normal website name — common with untrustworthy sites")
    if features.get('phish_multiple_subdomains', 0) == 1 or features.get('phish_adv_many_subdomains', 0) == 1:
        structural_flags.append("Has an unusually large number of sub-addresses before the main website name")
    if features.get('phish_long_path', 0) == 1:
        structural_flags.append("Web address is unusually long")
    if features.get('phish_many_params', 0) > 3:
        structural_flags.append("Link has an unusually large number of extra parameters attached")
    if features.get('phish_suspicious_tld', 0) == 1 or features.get('phish_adv_suspicious_tld', 0) == 1:
        structural_flags.append("Uses a domain ending often associated with scam or throwaway websites")
    if features.get('phish_adv_hyphen_count', 0) >= 3:
        structural_flags.append("Website name contains an unusual number of hyphens, sometimes used to imitate real brands")
    if features.get('suspicious_extension', 0) == 1:
        structural_flags.append("Link points to a file type sometimes used to spread harmful software")

    # --- Defacement signals ---
    if features.get('path_has_hacked_terms', 0) == 1:
        defacement_signals.append("Page address contains wording often left behind after a website has been compromised")
    if features.get('path_underscore_count', 0) >= 5:
        defacement_signals.append("Page address has unusual formatting, sometimes seen on tampered pages")

    # --- Live site checks ---
    if features.get('web_is_live', 1) == 0:
        live_site_checks.append("Website could not be reached during the check")
    else:
        if features.get('web_ssl_valid', 1) == 0:
            live_site_checks.append("Website's security certificate is missing or invalid")
        if features.get('web_has_login', 0) == 1:
            live_site_checks.append("Page contains a login form asking visitors to enter credentials")
        if features.get('web_password_fields', 0) > 0:
            live_site_checks.append("Page directly asks for a password")

    # --- Positive signal (only shown for benign-leaning results) ---
    # NOTE: is_gov_edu is intentionally NOT treated as a trust signal.
    # Training data shows .edu/.gov URLs are more often compromised/phishing
    # (attackers target trusted institutional domains) than genuinely benign,
    # and the sample size (13 rows total) is too small to trust either way.
    trust_signals = []

    return {
        "phishing_signals": phishing_signals,
        "structural_flags": structural_flags,
        "defacement_signals": defacement_signals,
        "live_site_checks": live_site_checks,
        "trust_signals": trust_signals,
    }


def format_explanation_text(explanation: dict, prediction: str = None) -> str:
    """Turns the categorized dict into readable markdown for Streamlit.
    `prediction` lets this catch cases where no rule-based flag fired
    but the model still predicted a non-benign class — meaning the
    TF-IDF text-pattern component (not covered by these rules) drove it."""
    labels = {
        "phishing_signals": "🎣 Phishing Signals",
        "structural_flags": "🏗️ Structural Red Flags",
        "defacement_signals": "💀 Defacement Signals",
        "live_site_checks": "🌐 Live Site Checks",
        "trust_signals": "✅ Trust Signals",
    }
    lines = []
    any_flags = False
    for key, title in labels.items():
        items = explanation.get(key, [])
        if items:
            any_flags = True
            lines.append(f"**{title}**")
            for item in items:
                lines.append(f"- {item}")
            lines.append("")
    if not any_flags:
        if prediction and prediction != "benign":
            return (f"⚠️ No structural red flags were found, but the model still flagged this as **{prediction}** "
                     f"based on subtle text patterns in the URL itself — patterns learned from training data "
                     f"that aren't captured by the specific checks above. Treat this result with some caution.")
        return "✅ No red flags detected — this URL looks clean based on all checks performed."
    return "\n".join(lines)
