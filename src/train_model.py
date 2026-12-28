import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

# Load dataset
df = pd.read_csv("data/dataset.csv")

X = df.drop("label", axis=1)
y = df["label"]

# Split data
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.25,
    random_state=42,
    stratify=y
)

# Create model
model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    class_weight="balanced"
)

# Train
print("[+] Training Random Forest...")
model.fit(X_train, y_train)

# Predict
predictions = model.predict(X_test)

# Results
print("\n=== MODEL RESULTS ===")

print(
    "Accuracy:",
    round(accuracy_score(y_test, predictions) * 100, 2),
    "%"
)

print("\nClassification Report:")
print(classification_report(y_test, predictions))

# Save model
Path("models").mkdir(exist_ok=True)

joblib.dump(model, "models/random_forest.pkl")

print("[+] Model saved successfully!")