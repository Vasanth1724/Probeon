import joblib
import pandas as pd
from app.ml.feature_extractor import extract_features

model = joblib.load("app/ml/xgboost_phishing_model.pkl")
cols = joblib.load("app/ml/feature_columns.pkl")

urls = [
    # legitimate sites, deep paths
    "https://github.com/anthropics/anthropic-sdk-python/blob/main/README.md",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.google.com/search?q=weather",
    "https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster",
    "https://www.amazon.in/dp/B08N5WRWNW",
    # made-up phishing-style patterns (not real sites)
    "https://paypal-login-verify.xyz/account/update",
    "http://192.168.1.5/login.php",
    "https://secure-bank-confirm.top",
]

for u in urls:
    X = pd.DataFrame([extract_features(u)])
    X = X.reindex(columns=cols, fill_value=0).fillna(0)
    p = model.predict_proba(X)[0][1]
    print(f"{p:.3f}  {u}")