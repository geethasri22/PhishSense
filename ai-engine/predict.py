import sys
import os
import json
import joblib

# Ensure local imports work regardless of working directory
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from preprocessing.text_cleaner import clean_text

CLASSIFIER_PATH = os.path.join(SCRIPT_DIR, "models", "classifier.joblib")
VECTORIZER_PATH = os.path.join(SCRIPT_DIR, "models", "vectorizer.joblib")
METADATA_PATH = os.path.join(SCRIPT_DIR, "models", "metadata.json")

def load_artifacts():
    if not (os.path.exists(CLASSIFIER_PATH) and os.path.exists(VECTORIZER_PATH)):
        return None, None, None
    try:
        classifier = joblib.load(CLASSIFIER_PATH)
        vectorizer = joblib.load(VECTORIZER_PATH)
        metadata = {}
        if os.path.exists(METADATA_PATH):
            try:
                with open(METADATA_PATH, "r", encoding="utf-8") as f:
                    metadata = json.load(f)
            except Exception:
                pass
        return classifier, vectorizer, metadata
    except Exception:
        return None, None, None

def predict_single(email_data):
    classifier, vectorizer, metadata = load_artifacts()
    if classifier is None or vectorizer is None:
        return {
            "status": "UNAVAILABLE",
            "prediction": "UNKNOWN",
            "score": 0,
            "confidence": 0.0,
            "probabilityPhishing": 0.0,
            "topMatchedFeatures": [],
            "modelVersion": "none",
            "error": "ML model artifacts not found on disk"
        }

    subject = email_data.get("subject", "") or ""
    body = email_data.get("body", "") or ""
    cleaned = clean_text(f"{subject} {body}")
    
    if not cleaned.strip():
        return {
            "status": "SUCCESS",
            "prediction": "SAFE",
            "score": 0,
            "confidence": 0.9,
            "probabilityPhishing": 0.0,
            "topMatchedFeatures": [],
            "modelVersion": metadata.get("model_version", "1.0.0") if metadata else "1.0.0"
        }

    X = vectorizer.transform([cleaned])
    probabilities = classifier.predict_proba(X)[0]
    prob_ham = float(probabilities[0])
    prob_phish = float(probabilities[1])

    # Find which features in this email contributed most to the score
    feature_names = vectorizer.get_feature_names_out()
    coefs = classifier.coef_[0]
    row = X.tocoo()
    matched_features = []
    for col, val in zip(row.col, row.data):
        weight = coefs[col] * val
        if weight > 0:  # Positively associated with phishing
            matched_features.append((feature_names[col], float(weight)))
    
    matched_features.sort(key=lambda x: x[1], reverse=True)
    top_matched = [f[0] for f in matched_features[:6]]

    score = int(round(prob_phish * 100))
    prediction = "PHISHING" if score >= 50 else "SAFE"
    confidence = float(max(prob_ham, prob_phish))

    return {
        "status": "SUCCESS",
        "prediction": prediction,
        "score": score,
        "confidence": round(confidence, 3),
        "probabilityPhishing": round(prob_phish, 4),
        "topMatchedFeatures": top_matched,
        "modelVersion": metadata.get("model_version", "1.0.0") if metadata else "1.0.0"
    }

def main():
    try:
        raw_input = ""
        if len(sys.argv) > 1:
            raw_input = sys.argv[1]
        elif not sys.stdin.isatty():
            raw_input = sys.stdin.read()

        if not raw_input.strip():
            print(json.dumps({"status": "ERROR", "error": "No input provided"}))
            sys.exit(0)
        
        email_data = json.loads(raw_input)
        result = predict_single(email_data)
        print(json.dumps(result))
    except Exception as e:
        print(json.dumps({"status": "ERROR", "error": str(e)}))
        sys.exit(0)

if __name__ == "__main__":
    main()
