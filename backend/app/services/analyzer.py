
from app.ml.feature_extractor import extract_features


def analyze_website(url: str):
    features = extract_features(url)
    return {
        "features": features,
        "trust_score": 95,
        "security_score": 98,
        "privacy_score": 80,
        "recommendation": "Safe"
    }