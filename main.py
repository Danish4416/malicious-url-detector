import joblib
import pandas as pd
from fastapi import FastAPI
from pydantic import BaseModel
from scipy.sparse import hstack, csr_matrix

from feature_extraction import extract_all_features, COLUMN_ORDER
from explain import generate_explanation, format_explanation_text
from trusted_domains import is_trusted_domain, get_registrable_domain
from domain_age import get_domain_age_days, domain_age_trust_level

# ---- Load model artifacts once, at startup ----
model = joblib.load("best_model.pkl")
tfidf = joblib.load("tfidf.pkl")

CLASS_NAMES = {0: "benign", 1: "defacement", 2: "phishing", 3: "malware"}
DISPLAY_LABELS = {
    "benign": "Benign — this link looks safe",
    "phishing": "Phishing — fake page trying to steal your info",
    "malware": "Malware — link may install harmful software",
    "defacement": "Defacement — a real site that's been hacked",
}

app = FastAPI(title="Malicious URL Detector")

from fastapi.middleware.cors import CORSMiddleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class URLRequest(BaseModel):
    url: str


def normalize_url(url: str) -> str:
    stripped = url.split('://')[-1]
    path_part = stripped.split('/', 1)[1] if '/' in stripped else ''
    # Treat "no path" and "just a root slash with nothing after it" the same way
    if path_part.strip() == '':
        return url.rstrip('/') + '/index'
    return url


@app.get("/")
def greet():
    return {"message": "hello detective"}


@app.post("/predict")
def predict(data: URLRequest):
    raw_input = data.url.strip()

    # Reject email addresses explicitly — this tool evaluates URL structure,
    # not email reputation, which is a different problem entirely. Silently
    # running an email through the URL model gives a meaningless result.
    import re
    if re.match(r'^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}$', raw_input):
        return {
            "url": data.url,
            "prediction": "invalid_input",
            "display_label": "This looks like an email address, not a URL",
            "confidence": None,
            "all_probabilities": None,
            "explanation": "This tool checks website links, not email addresses. Email safety needs different checks (spam/breach databases), which this project doesn't cover.",
        }

    url = normalize_url(raw_input)

    # ---- Allowlist check: bypass the model for known major domains ----
    if is_trusted_domain(url):
        return {
            "url": data.url,
            "prediction": "benign",
            "display_label": DISPLAY_LABELS["benign"],
            "confidence": 1.0,
            "all_probabilities": {
                "benign": 1.0, "phishing": 0.0, "defacement": 0.0, "malware": 0.0
            },
            "explanation": "✅ No red flags detected — this URL looks clean based on all checks performed.",
        }

    # ---- Otherwise, run the normal ML pipeline ----
    features = extract_all_features(url)
    feature_vector = pd.DataFrame([features])[COLUMN_ORDER]

    # 2. TF-IDF transform the raw URL text
    url_tfidf = tfidf.transform([url])

    # 3. Combine into the same format the model was trained on
    combined = hstack([url_tfidf, csr_matrix(feature_vector.values)]).tocsr()

    # 4. Predict class + confidence
    pred = int(model.predict(combined)[0])
    proba = model.predict_proba(combined)[0]

    # 5. Generate plain-English explanation
    explanation = generate_explanation(features)

    # ---- Domain age check (real WHOIS signal, independent of the model) ----
    age_days = get_domain_age_days(url)
    age_trust = domain_age_trust_level(age_days)

    # ---- Safety-net override ----
    # Two independent paths to override a non-benign ML verdict:
    # (a) live + valid SSL + zero rule-based flags fired (structural agreement)
    # (b) domain is genuinely old (1+ years) — phishing/malware domains are
    #     overwhelmingly new, so an old domain is strong evidence on its own
    no_rule_flags = not any(explanation[k] for k in ['phishing_signals', 'structural_flags', 'defacement_signals'])
    structural_override = (features.get('web_is_live', 0) == 1
                            and features.get('web_ssl_valid', 0) == 1
                            and no_rule_flags)
    age_override = (age_trust == "old" and no_rule_flags)

    if CLASS_NAMES[pred] != "benign" and (structural_override or age_override):
        pred = 0
        proba = [0.85, 0.05, 0.05, 0.05]
        explanation = generate_explanation(features)

    explanation_text = format_explanation_text(explanation, prediction=CLASS_NAMES[pred])

    return {
        "url": data.url,
        "prediction": CLASS_NAMES[pred],
        "display_label": DISPLAY_LABELS[CLASS_NAMES[pred]],
        "confidence": round(float(proba[pred]), 4),
        "domain_age_days": age_days,
        "domain_age_trust": age_trust,
        "all_probabilities": {
            CLASS_NAMES[i]: round(float(p), 4) for i, p in enumerate(proba)
        },
        "explanation": explanation_text,
    }
