import json
import pandas as pd
import matplotlib.pyplot as plt

from pathlib import Path

RESULTS_DIR = Path("results")
RESULTS_DIR.mkdir(exist_ok=True)

# Load evaluation metrics
with open(RESULTS_DIR / "research_metrics.json", "r") as file:
    metrics = json.load(file)

df = pd.DataFrame(metrics).T

# ==============================
# 1. PERFORMANCE COMPARISON
# ==============================

metric_columns = [
    "accuracy",
    "precision_macro",
    "recall_macro",
    "f1_macro"
]

df[metric_columns].plot(
    kind="bar",
    figsize=(11, 6)
)

plt.title("Static vs Dynamic vs Hybrid Performance")
plt.ylabel("Score")
plt.xlabel("Analysis Method")
plt.ylim(0, 1.05)
plt.xticks(rotation=0)
plt.legend(
    ["Accuracy", "Precision", "Recall", "F1-score"]
)
plt.tight_layout()

plt.savefig(
    RESULTS_DIR / "performance_comparison.png",
    dpi=300
)
plt.close()

# ==============================
# 2. ACCURACY COMPARISON
# ==============================

plt.figure(figsize=(8, 5))

plt.bar(df.index, df["accuracy"])

plt.title("Accuracy Comparison")
plt.ylabel("Accuracy")
plt.ylim(0, 1.05)

for i, value in enumerate(df["accuracy"]):
    plt.text(i, value + 0.015, f"{value * 100:.2f}%", ha="center")

plt.tight_layout()
plt.savefig(RESULTS_DIR / "accuracy_comparison.png", dpi=300)
plt.close()

# ==============================
# 3. CONFUSION MATRICES
# ==============================

for name, result in metrics.items():

    matrix = result["confusion_matrix"]

    plt.figure(figsize=(6, 5))

    plt.imshow(matrix)

    plt.title(f"{name} Confusion Matrix")
    plt.xlabel("Predicted Label")
    plt.ylabel("Actual Label")

    plt.xticks([0, 1], ["Normal", "Port Scan"])
    plt.yticks([0, 1], ["Normal", "Port Scan"])

    for i in range(2):
        for j in range(2):
            plt.text(
                j, i, str(matrix[i][j]),
                ha="center",
                va="center"
            )

    plt.colorbar()
    plt.tight_layout()

    plt.savefig(
        RESULTS_DIR / f"{name.lower()}_confusion_matrix.png",
        dpi=300
    )

    plt.close()

# ==============================
# 4. FEATURE IMPORTANCE
# ==============================

for name in ["static", "dynamic", "hybrid"]:

    file_path = RESULTS_DIR / f"{name}_feature_importance.csv"

    importance = pd.read_csv(file_path)
    importance = importance.sort_values(
        "Importance",
        ascending=True
    )

    plt.figure(figsize=(10, 6))

    plt.barh(
        importance["Feature"],
        importance["Importance"]
    )

    plt.title(f"{name.title()} Feature Importance")
    plt.xlabel("Importance")

    plt.tight_layout()

    plt.savefig(
        RESULTS_DIR / f"{name}_feature_importance.png",
        dpi=300
    )

    plt.close()

print("=" * 50)
print("RESEARCH CHARTS GENERATED")
print("=" * 50)

for file in sorted(RESULTS_DIR.glob("*.png")):
    print("[+] Created:", file.name)

print("\n[+] All charts saved successfully!")