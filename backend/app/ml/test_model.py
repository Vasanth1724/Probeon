import joblib
import pandas as pd
from app.ml.feature_extractor import extract_features


model = joblib.load("app/ml/xgboost_phishing_model.pkl")
feature_columns = joblib.load("app/ml/feature_columns.pkl")


urls = [
    "https://chatgpt.com",
    "https://google.com",
    "https://github.com",
    "https://microsoft.com",
    "https://wikipedia.org",
    "https://amazon.com",
    "https://apple.com",
    "https://www.linkedin.com",
]


for url in urls:

    features = extract_features(url)

    X = pd.DataFrame([features])

    X = X[feature_columns]

    prediction = int(model.predict(X)[0])
    probabilities = model.predict_proba(X)[0]

    result = "Legitimate" if prediction == 1 else "Phishing"

    print("\nURL:", url)
    print("Prediction:", result)
    print("Phishing probability:", round(probabilities[0] * 100, 2), "%")
    print("Legitimate probability:", round(probabilities[1] * 100, 2), "%")