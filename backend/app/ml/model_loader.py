import joblib


model = joblib.load(
    "app/ml/xgboost_phishing_model.pkl"
)

feature_columns = joblib.load(
    "app/ml/feature_columns.pkl"
)