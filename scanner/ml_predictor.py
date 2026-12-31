import joblib
import pandas as pd

from pathlib import Path
from django.conf import settings

from .feature_extractor import extract_features


# Candidate model location
MODEL_PATH = (
    Path(settings.BASE_DIR)
    / "scanner"
    / "ml_models"
    / "phishing_model_combined_candidate.pkl"
)

# Prediction thresholds
PHISHING_THRESHOLD = 0.80
LEGITIMATE_THRESHOLD = 0.20


# Load trained model
_model_data = joblib.load(MODEL_PATH)

model = _model_data["model"]
FEATURES = _model_data["features"]
LABELS = _model_data["labels"]


def predict_url(url):

    # Extract URL features
    extracted_features = extract_features(url)

    # Prepare input
    input_data = pd.DataFrame(
        [[extracted_features[feature] for feature in FEATURES]],
        columns=FEATURES
    )

    # Get prediction probabilities
    probabilities = model.predict_proba(input_data)[0]

    # Find phishing probability (class 0)
    phishing_index = list(model.classes_).index(0)

    phishing_probability = float(
        probabilities[phishing_index]
    )

    legitimate_probability = 1 - phishing_probability

    # Classify into three categories
    if phishing_probability >= PHISHING_THRESHOLD:

        prediction = "Phishing"
        status = "danger"
        prediction_code = 0
        confidence = phishing_probability * 100

    elif phishing_probability <= LEGITIMATE_THRESHOLD:

        prediction = "Legitimate"
        status = "safe"
        prediction_code = 1
        confidence = legitimate_probability * 100

    else:

        prediction = "Uncertain"
        status = "warning"
        prediction_code = 2
        confidence = max(
            phishing_probability,
            legitimate_probability
        ) * 100

    return {
        "prediction": prediction,
        "status": status,
        "confidence": round(confidence, 2),
        "prediction_code": prediction_code,
        "phishing_probability": round(
            phishing_probability * 100, 2
        ),
        "legitimate_probability": round(
            legitimate_probability * 100, 2
        ),
        "threshold": PHISHING_THRESHOLD
    }