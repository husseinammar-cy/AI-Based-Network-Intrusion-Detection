import pandas as pd
import joblib
import json

from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

# ==============================
# CONFIGURATION
# ==============================

DATASETS = {
    "Static": {
        "file": "data/static_dataset.csv",
        "model": "models/static_rf.pkl"
    },
    "Dynamic": {
        "file": "data/dynamic_dataset.csv",
        "model": "models/dynamic_rf.pkl"
    },
    "Hybrid": {
        "file": "data/hybrid_dataset.csv",
        "model": "models/hybrid_rf.pkl"
    }
}

TRAIN_SESSIONS = [
    "normal_01", "normal_02", "normal_03",
    "scan_01", "scan_02", "scan_03"
]

TEST_SESSIONS = [
    "normal_04", "normal_05",
    "scan_04", "scan_05"
]

MODEL_SETTINGS = {
    "n_estimators": 100,
    "random_state": 42,
    "class_weight": "balanced"
}

Path("models").mkdir(exist_ok=True)
Path("results").mkdir(exist_ok=True)

all_results = {}

print("=" * 55)
print("AI NETWORK INTRUSION DETECTION")
print("STATIC vs DYNAMIC vs HYBRID")
print("=" * 55)

# ==============================
# TRAIN AND EVALUATE
# ==============================

for name, config in DATASETS.items():

    print(f"\n========== {name.upper()} MODEL ==========")

    df = pd.read_csv(config["file"])

    train_df = df[df["capture_id"].isin(TRAIN_SESSIONS)].copy()
    test_df = df[df["capture_id"].isin(TEST_SESSIONS)].copy()

    # Exclude metadata from model features
    X_train = train_df.drop(columns=["capture_id", "label"])
    y_train = train_df["label"]

    X_test = test_df.drop(columns=["capture_id", "label"])
    y_test = test_df["label"]

    # Verify session separation
    train_groups = set(train_df["capture_id"])
    test_groups = set(test_df["capture_id"])

    assert train_groups.isdisjoint(test_groups)

    print("Features:", len(X_train.columns))
    print("Training records:", len(X_train))
    print("Testing records:", len(X_test))
    print("Training sessions:", sorted(train_groups))
    print("Testing sessions:", sorted(test_groups))

    # Train Random Forest
    model = RandomForestClassifier(**MODEL_SETTINGS)
    model.fit(X_train, y_train)

    # Predictions
    predictions = model.predict(X_test)

    # Metrics
    accuracy = accuracy_score(y_test, predictions)
    precision = precision_score(
        y_test, predictions, average="macro", zero_division=0
    )
    recall = recall_score(
        y_test, predictions, average="macro", zero_division=0
    )
    f1 = f1_score(
        y_test, predictions, average="macro", zero_division=0
    )

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=["normal", "port_scan"]
    )

    report = classification_report(
        y_test,
        predictions,
        labels=["normal", "port_scan"],
        zero_division=0
    )

    # Save model
    joblib.dump(model, config["model"])

    # Display results
    print("\nAccuracy:", round(accuracy * 100, 2), "%")
    print("Macro Precision:", round(precision * 100, 2), "%")
    print("Macro Recall:", round(recall * 100, 2), "%")
    print("Macro F1-score:", round(f1 * 100, 2), "%")

    print("\nClassification Report:")
    print(report)

    print("Confusion Matrix:")
    print(matrix)

    all_results[name] = {
        "accuracy": round(accuracy, 4),
        "precision_macro": round(precision, 4),
        "recall_macro": round(recall, 4),
        "f1_macro": round(f1, 4),
        "confusion_matrix": matrix.tolist(),
        "features": len(X_train.columns),
        "training_records": len(X_train),
        "testing_records": len(X_test)
    }

# ==============================
# SAVE COMPARISON RESULTS
# ==============================

with open("results/research_metrics.json", "w") as file:
    json.dump(all_results, file, indent=4)

comparison = pd.DataFrame(all_results).T
comparison.to_csv("results/research_comparison.csv")

print("\n" + "=" * 55)
print("FINAL RESEARCH COMPARISON")
print("=" * 55)

print(comparison)

print("\n[+] All three models trained successfully!")
print("[+] Models saved in models/")
print("[+] Metrics saved in results/")