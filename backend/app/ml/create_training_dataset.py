import pandas as pd

from app.ml.feature_extractor import extract_features


INPUT_FILE = "app/ml/dataset/Phishing_URL_Dataset.csv"
OUTPUT_FILE = "app/ml/dataset/url_features_dataset.csv"


# Load original dataset
df = pd.read_csv(INPUT_FILE)

print("Original dataset:", len(df))

print("\nClass distribution:")
print(df["label"].value_counts())


# Extract URL features
records = []

for index, row in df.iterrows():

    url = str(row["URL"])
    label = int(row["label"])

    features = extract_features(url)

    record = {
        "URL": url,
        "label": label
    }

    record.update(features)

    records.append(record)

    if (index + 1) % 10000 == 0:
        print(f"Processed {index + 1}/{len(df)} URLs")


# Create dataframe
features_df = pd.DataFrame(records)


# Save
features_df.to_csv(
    OUTPUT_FILE,
    index=False
)


print("\n==============================")
print("Dataset created successfully!")
print("==============================")

print("Rows:", len(features_df))
print("Columns:", len(features_df.columns))

print("\nClass distribution:")
print(features_df["label"].value_counts())

print("\nSaved to:")
print(OUTPUT_FILE)