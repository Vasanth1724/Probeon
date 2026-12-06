import joblib
import pandas as pd
from app.ml.feature_extractor import extract_features

model = joblib.load("app/ml/xgboost_phishing_model.pkl")
cols = joblib.load("app/ml/feature_columns.pkl")

urls = [
    "https://chatgpt.com", "https://www.chatgpt.com",
    "https://github.com", "https://www.github.com",
    "https://openai.com", "https://www.openai.com",
]

for u in urls:
    feats = extract_features(u)
    X = pd.DataFrame([feats])
    for c in X.select_dtypes(include="bool").columns:
        X[c] = X[c].astype(int)
    X = X.reindex(columns=cols, fill_value=0).fillna(0)
    p = model.predict_proba(X)[0]
    print(f"{u:30s} P(label=1) = {p[1]:.4f}")