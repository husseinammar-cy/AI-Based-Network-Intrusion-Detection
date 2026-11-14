import pandas as pd
from pathlib import Path

FILES = {
    "Static": "data/static_dataset.csv",
    "Dynamic": "data/dynamic_dataset.csv",
    "Hybrid": "data/hybrid_dataset.csv"
}

print("========== DATA VALIDATION ==========")

for name, filename in FILES.items():

    df = pd.read_csv(filename)

    features = df.drop(columns=["capture_id", "label"])

    print(f"\n--- {name} ---")
    print("Records:", len(df))
    print("Features:", len(features.columns))
    print("Sessions:", df["capture_id"].nunique())
    print("Missing values:", df.isnull().sum().sum())
    print("Non-numeric values:",
          sum(not pd.api.types.is_numeric_dtype(features[c])
              for c in features.columns))

    print("Labels:")
    print(df["label"].value_counts().to_dict())

    print("Sessions:")
    print(sorted(df["capture_id"].unique()))

print("\n[+] Validation completed!")