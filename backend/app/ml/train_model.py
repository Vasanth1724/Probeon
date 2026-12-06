import pandas as pd
import joblib
import tldextract

from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import classification_report, confusion_matrix
from xgboost import XGBClassifier

from app.ml.feature_extractor import extract_features, get_host


DATASET = "app/ml/dataset/Phishing_URL_Dataset.csv"

# --------------------------------
# Load
# --------------------------------
df = pd.read_csv(DATASET)
print("Dataset shape:", df.shape)
print("\nClass distribution:")
print(df["label"].value_counts())


# --------------------------------
# Reduce each URL to its normalized hostname
# --------------------------------
def safe_host(u):
    try:
        return get_host(str(u))
    except Exception:
        return ""

df["host"] = df["URL"].map(safe_host)
df = df[df["host"] != ""]

# Drop hosts that appear with BOTH labels, then drop duplicate hosts
label_counts = df.groupby("host")["label"].nunique()
conflicting = label_counts[label_counts > 1].index
print("\nHosts with conflicting labels (dropped):", len(conflicting))
df = df[~df["host"].isin(conflicting)]
df = df.drop_duplicates(subset="host").reset_index(drop=True)

print("After host de-duplication:", df.shape)
print(df["label"].value_counts())


# --------------------------------
# Features
# --------------------------------
print("\nExtracting host features...")
X = pd.DataFrame([extract_features(h) for h in df["host"]])
y = df["label"]
X = X.fillna(0)

print("Feature matrix shape:", X.shape)


# --------------------------------
# Group split by registered domain
# --------------------------------
def get_group(host):
    e = tldextract.extract(host)
    return f"{e.domain}.{e.suffix}" if e.suffix else (e.domain or host)

groups = df["host"].map(get_group)

splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
train_idx, test_idx = next(splitter.split(X, y, groups))

X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

print("Training samples:", len(X_train))
print("Testing samples:", len(X_test))


# --------------------------------
# Train
# --------------------------------
model = XGBClassifier(n_estimators=100, random_state=42, eval_metric="logloss")
print("\nTraining XGBoost...")
model.fit(X_train, y_train)

imp = pd.Series(model.feature_importances_, index=X.columns).sort_values(ascending=False)
print("\nTop features:\n", imp.head(10))


# --------------------------------
# Evaluate
# --------------------------------
predictions = model.predict(X_test)

print("\nClassification Report (0 = Phishing, 1 = Legitimate):")
print(classification_report(y_test, predictions, target_names=["Phishing", "Legitimate"]))

cm = confusion_matrix(y_test, predictions)
print("Confusion Matrix:")
print(cm)

tn, fp, fn, tp = cm.ravel()
print(f"\nLegitimate sites wrongly flagged as phishing: {fn / (fn + tp):.4f}")
print(f"Phishing sites wrongly passed as legitimate:  {fp / (fp + tn):.4f}")


# --------------------------------
# Sanity check: path must no longer matter
# --------------------------------
print("\nSanity check, P(legitimate):")
for u in [
    "https://github.com",
    "https://github.com/anthropics/anthropic-sdk-python/blob/main/README.md",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://stackoverflow.com/questions/11227809/why-is-processing-a-sorted-array-faster",
    "https://www.amazon.in/dp/B08N5WRWNW",
    "https://paypal-login-verify.xyz/account/update",
    "https://secure-bank-confirm.top",
]:
    Xs = pd.DataFrame([extract_features(u)])[list(X.columns)]
    print(f"  {model.predict_proba(Xs)[0][1]:.4f}  {u}")


# --------------------------------
# Save
# --------------------------------
joblib.dump(model, "app/ml/xgboost_phishing_model.pkl")
joblib.dump(list(X.columns), "app/ml/feature_columns.pkl")

print("\nModel saved successfully!")
print("Number of model features:", model.n_features_in_)