import os
import pandas as pd

from app.ml.feature_extractor import extract_features
from app.services.whois_service import get_whois_info
from app.services.ssl_checker import get_ssl_info


# =========================
# Configuration
# =========================

INPUT_FILE = "app/ml/dataset/Phishing_URL_Dataset.csv"
OUTPUT_FILE = "app/ml/dataset/enriched_dataset.csv"

SAMPLE_PER_CLASS = 100
SAVE_EVERY = 50


# =========================
# Load original dataset
# =========================

df = pd.read_csv(INPUT_FILE)

print("Original dataset:", len(df))
print("Class distribution:")
print(df["label"].value_counts())


# =========================
# Select 5000 from each class
# =========================

legitimate = df[df["label"] == 1].sample(
    n=SAMPLE_PER_CLASS,
    random_state=42
)

phishing = df[df["label"] == 0].sample(
    n=SAMPLE_PER_CLASS,
    random_state=42
)

sample_df = pd.concat(
    [legitimate, phishing],
    ignore_index=True
)

# Shuffle
sample_df = sample_df.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)


# =========================
# Load existing progress
# =========================

if os.path.exists(OUTPUT_FILE):

    enriched_df = pd.read_csv(OUTPUT_FILE)

    processed_urls = set(
        enriched_df["URL"].astype(str)
    )

    print(f"\nExisting enriched rows: {len(enriched_df)}")
    print(f"Already processed URLs: {len(processed_urls)}")

else:

    enriched_df = pd.DataFrame()
    processed_urls = set()

    print("\nNo previous enrichment found.")


# =========================
# Process URLs
# =========================

new_records = []

total = len(sample_df)

for index, row in sample_df.iterrows():

    url = str(row["URL"])
    label = int(row["label"])

    # Skip URLs already processed
    if url in processed_urls:
        continue

    print(f"\nProcessing {index + 1}/{total}")
    print(url)

    # -------------------------
    # URL features
    # -------------------------

    url_features = extract_features(url)

    # -------------------------
    # WHOIS
    # -------------------------

    try:
        whois_features = get_whois_info(url)
    except Exception as e:
        print("WHOIS failed:", str(e))
        whois_features = {}

    # -------------------------
    # SSL
    # -------------------------

    try:
        ssl_features = get_ssl_info(url)
    except Exception as e:
        print("SSL failed:", str(e))
        ssl_features = {}

    # -------------------------
    # Create record
    # -------------------------

    record = {
        "URL": url,
        "label": label
    }

    # URL lexical features
    record.update(url_features)

    # WHOIS features
    record["domain_age_days"] = whois_features.get(
        "domain_age_days",
        0
    )

    record["days_until_expiry"] = whois_features.get(
        "days_until_expiry",
        0
    )

    record["registrar_exists"] = int(
        whois_features.get(
            "registrar_exists",
            False
        )
    )

    # SSL features
    record["ssl_valid"] = int(
        ssl_features.get(
            "ssl_valid",
            False
        )
    )

    record["expired"] = int(
        ssl_features.get(
            "expired",
            False
        )
    )

    record["certificate_days_left"] = ssl_features.get(
        "certificate_days_left",
        0
    )

    new_records.append(record)
    processed_urls.add(url)


    # =========================
    # Save progress
    # =========================

    if len(new_records) >= SAVE_EVERY:

        new_df = pd.DataFrame(new_records)

        enriched_df = pd.concat(
            [enriched_df, new_df],
            ignore_index=True
        )

        enriched_df.to_csv(
            OUTPUT_FILE,
            index=False
        )

        print(
            f"\nProgress saved: "
            f"{len(enriched_df)} rows"
        )

        new_records = []


# =========================
# Save remaining records
# =========================

if new_records:

    new_df = pd.DataFrame(new_records)

    enriched_df = pd.concat(
        [enriched_df, new_df],
        ignore_index=True
    )

    enriched_df.to_csv(
        OUTPUT_FILE,
        index=False
    )


# =========================
# Final result
# =========================

print("\n================================")
print("Enrichment completed!")
print("Total enriched rows:", len(enriched_df))
print("================================")

print("\nClass distribution:")
print(enriched_df["label"].value_counts())