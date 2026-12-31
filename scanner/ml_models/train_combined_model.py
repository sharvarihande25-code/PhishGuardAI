import sys
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
import joblib

from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score
)

BASE_DIR = Path(__file__).resolve().parents[2]
ML_DIR = BASE_DIR / "scanner" / "ml_models"

DATASET_PATH = ML_DIR / "combined_phishing_dataset.csv"
MODEL_PATH = ML_DIR / "phishing_model_combined_candidate.pkl"

sys.path.insert(0, str(BASE_DIR))

from scanner.feature_extractor import extract_features

FEATURES = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL"
]


def extract_domain(url):
    try:
        parsed = urlsplit(str(url))
        return (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


print("=" * 55)
print("PHISHGUARD AI - THRESHOLD ANALYSIS")
print("=" * 55)

print("\nLoading combined dataset...")

df = pd.read_csv(DATASET_PATH)
df = df.dropna(subset=["url", "label", "source"]).copy()
df["label"] = df["label"].astype(int)

df["domain"] = df["url"].apply(extract_domain)
df = df[df["domain"] != ""].reset_index(drop=True)

print("Usable records:", len(df))

print("\nExtracting URL features...")

feature_records = []

for i, url in enumerate(df["url"]):
    feature_records.append(extract_features(str(url)))

    if (i + 1) % 25000 == 0:
        print("Processed:", i + 1)

X = pd.DataFrame(feature_records)[FEATURES]
y = df["label"].values
groups = df["domain"].values
sources = df["source"].values

print("\nFeature extraction completed.")

print("\nSplitting data by hostname...")

split1 = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

dev_idx, test_idx = next(split1.split(X, y, groups))

split2 = GroupShuffleSplit(
    n_splits=1,
    test_size=0.20,
    random_state=42
)

train_relative, val_relative = next(
    split2.split(
        X.iloc[dev_idx],
        y[dev_idx],
        groups[dev_idx]
    )
)

train_idx = dev_idx[train_relative]
val_idx = dev_idx[val_relative]

print("Training:", len(train_idx))
print("Validation:", len(val_idx))
print("Testing:", len(test_idx))

print("\nTraining Random Forest...")

model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1,
    min_samples_leaf=2
)

model.fit(X.iloc[train_idx], y[train_idx])

print("Training completed!")

# Get probability of phishing (class 0)
phishing_column = list(model.classes_).index(0)

val_probabilities = model.predict_proba(
    X.iloc[val_idx]
)[:, phishing_column]

test_probabilities = model.predict_proba(
    X.iloc[test_idx]
)[:, phishing_column]

# Threshold analysis on validation set
print("\n========== VALIDATION THRESHOLD ANALYSIS ==========")

thresholds = [0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90]

for threshold in thresholds:

    predictions = (
        val_probabilities >= threshold
    ).astype(int)

    # Convert phishing decision into original labels:
    # 0 = Phishing, 1 = Legitimate
    predicted_labels = 1 - predictions

    phishing_precision = precision_score(
        1 - y[val_idx],
        predictions,
        zero_division=0
    )

    phishing_recall = recall_score(
        1 - y[val_idx],
        predictions,
        zero_division=0
    )

    phishing_f1 = f1_score(
        1 - y[val_idx],
        predictions,
        zero_division=0
    )

    legitimate_recall = recall_score(
        y[val_idx],
        predicted_labels,
        pos_label=1,
        zero_division=0
    )

    accuracy = accuracy_score(
        y[val_idx],
        predicted_labels
    )

    print(
        f"\nThreshold: {threshold:.2f}"
        f"\nAccuracy: {accuracy * 100:.2f}%"
        f"\nPhishing Precision: {phishing_precision * 100:.2f}%"
        f"\nPhishing Recall: {phishing_recall * 100:.2f}%"
        f"\nPhishing F1: {phishing_f1 * 100:.2f}%"
        f"\nLegitimate Recall: {legitimate_recall * 100:.2f}%"
    )

# Final test evaluation at default threshold
print("\n========== FINAL TEST AT 0.50 THRESHOLD ==========")

test_predictions = (
    test_probabilities >= 0.50
).astype(int)

test_labels_predicted = 1 - test_predictions

print("Accuracy:",
      round(accuracy_score(
          y[test_idx],
          test_labels_predicted
      ) * 100, 2), "%")

print("\nClassification Report:")

print(classification_report(
    y[test_idx],
    test_labels_predicted,
    labels=[0, 1],
    target_names=["Phishing", "Legitimate"],
    zero_division=0
))

print("Confusion Matrix:")
print(confusion_matrix(
    y[test_idx],
    test_labels_predicted,
    labels=[0, 1]
))

# Source-wise test analysis
print("\n========== SOURCE-WISE TEST RESULTS ==========")

test_sources = sources[test_idx]
test_labels = y[test_idx]

for source_name in ["original", "independent"]:

    mask = test_sources == source_name

    if mask.sum() == 0:
        continue

    actual = test_labels[mask]
    predicted = test_labels_predicted[mask]

    print(f"\nSource: {source_name}")
    print("Records:", mask.sum())

    print("Accuracy:",
          round(accuracy_score(actual, predicted) * 100, 2), "%")

    print(classification_report(
        actual,
        predicted,
        labels=[0, 1],
        target_names=["Phishing", "Legitimate"],
        zero_division=0
    ))

# Save candidate model
model_data = {
    "model": model,
    "features": FEATURES,
    "labels": {
        0: "Phishing",
        1: "Legitimate"
    }
}

joblib.dump(model_data, MODEL_PATH)

print("\nCandidate model saved:", MODEL_PATH)
print("\nOriginal production model remains untouched.")
print("\nTHRESHOLD ANALYSIS COMPLETED!")

# Independent dataset threshold analysis
print("\n========== INDEPENDENT DATASET THRESHOLD ANALYSIS ==========")

independent_mask = test_sources == "independent"

independent_actual = test_labels[independent_mask]
independent_probabilities = test_probabilities[independent_mask]

for threshold in [0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90]:

    phishing_predictions = (
        independent_probabilities >= threshold
    ).astype(int)

    predicted_labels = 1 - phishing_predictions

    print(f"\nThreshold: {threshold:.2f}")

    print("Accuracy:",
          round(accuracy_score(
              independent_actual,
              predicted_labels
          ) * 100, 2), "%")

    print("Classification Report:")

    print(classification_report(
        independent_actual,
        predicted_labels,
        labels=[0, 1],
        target_names=["Phishing", "Legitimate"],
        zero_division=0
    ))

    print("Confusion Matrix:")

    print(confusion_matrix(
        independent_actual,
        predicted_labels,
        labels=[0, 1]
    ))
