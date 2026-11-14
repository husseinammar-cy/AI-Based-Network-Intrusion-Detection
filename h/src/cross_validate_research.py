import pandas as pd
import numpy as np
import json
import joblib

from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

# ==========================================
# CONFIGURATION
# ==========================================

DATASETS = {
    "Static": "data/static_dataset.csv",
    "Dynamic": "data/dynamic_dataset.csv",
    "Hybrid": "data/hybrid_dataset.csv"
}

MODEL_SETTINGS = {
    "n_estimators": 100,
    "random_state": 42,
    "class_weight": "balanced"
}

N_SPLITS = 5

Path("results").mkdir(exist_ok=True)

# ==========================================
# LOAD DATASETS
# ==========================================

datasets = {}

for name, filename in DATASETS.items():
    datasets[name] = pd.read_csv(filename)

# Verify identical session ordering
reference = datasets["Static"]

for name, df in datasets.items():
    assert len(df) == len(reference)
    assert df["capture_id"].equals(reference["capture_id"])
    assert df["label"].equals(reference["label"])

X_reference = reference.drop(columns=["capture_id", "label"])
y = reference["label"]
groups = reference["capture_id"]

# ==========================================
# GROUP CROSS VALIDATION
# ==========================================

cv = StratifiedGroupKFold(
    n_splits=N_SPLITS,
    shuffle=True,
    random_state=42
)

splits = list(cv.split(X_reference, y, groups))

print("=" * 60)
print("5-FOLD GROUP CROSS VALIDATION")
print("=" * 60)

all_results = {}

for name, df in datasets.items():

    print(f"\n========== {name.upper()} ==========")

    X = df.drop(columns=["capture_id", "label"])

    fold_results = []

    for fold, (train_idx, test_idx) in enumerate(splits, start=1):

        X_train = X.iloc[train_idx]
        X_test = X.iloc[test_idx]

        y_train = y.iloc[train_idx]
        y_test = y.iloc[test_idx]

        train_groups = set(groups.iloc[train_idx])
        test_groups = set(groups.iloc[test_idx])

        # Prevent session leakage
        assert train_groups.isdisjoint(test_groups)

        if len(y_train.unique()) != 2 or len(y_test.unique()) != 2:
            raise ValueError(
                f"Fold {fold} does not contain both classes."
            )

        model = RandomForestClassifier(**MODEL_SETTINGS)

        model.fit(X_train, y_train)

        predictions = model.predict(X_test)

        metrics = {
            "accuracy": accuracy_score(y_test, predictions),
            "precision_macro": precision_score(
                y_test, predictions, average="macro"
            ),
            "recall_macro": recall_score(
                y_test, predictions, average="macro"
            ),
            "f1_macro": f1_score(
                y_test, predictions, average="macro"
            )
        }

        matrix = confusion_matrix(
            y_test,
            predictions,
            labels=["normal", "port_scan"]
        )

        fold_results.append(metrics)

        print(f"\nFold {fold}")
        print("Training sessions:", sorted(train_groups))
        print("Testing sessions:", sorted(test_groups))
        print("Training records:", len(train_idx))
        print("Testing records:", len(test_idx))
        print("Accuracy:", round(metrics["accuracy"] * 100, 2), "%")
        print("Precision:", round(metrics["precision_macro"] * 100, 2), "%")
        print("Recall:", round(metrics["recall_macro"] * 100, 2), "%")
        print("F1-score:", round(metrics["f1_macro"] * 100, 2), "%")
        print("Confusion Matrix:")
        print(matrix)

    # ======================================
    # CALCULATE MEAN AND STANDARD DEVIATION
    # ======================================

    fold_df = pd.DataFrame(fold_results)

    summary = {}

    for metric in fold_df.columns:
        summary[metric + "_mean"] = round(
            float(fold_df[metric].mean()), 4
        )

        summary[metric + "_std"] = round(
            float(fold_df[metric].std(ddof=1)), 4
        )

    all_results[name] = {
        "features": len(X.columns),
        "folds": N_SPLITS,
        **summary
    }

# ==========================================
# SAVE RESULTS
# ==========================================

with open(
    "results/group_cv_metrics.json",
    "w",
    encoding="utf-8"
) as file:
    json.dump(all_results, file, indent=4)

comparison = pd.DataFrame(all_results).T

comparison.to_csv(
    "results/group_cv_comparison.csv"
)

print("\n" + "=" * 60)
print("FINAL GROUP CROSS VALIDATION COMPARISON")
print("=" * 60)

print(comparison)

print("\n[+] Cross-validation completed successfully!")
print("[+] Results saved in results/group_cv_metrics.json")
print("[+] Comparison saved in results/group_cv_comparison.csv")