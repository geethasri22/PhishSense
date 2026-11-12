import os
import json
import datetime
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, accuracy_score, f1_score

from preprocessing.text_cleaner import clean_text

def train_model():
    os.makedirs("ai-engine/models", exist_ok=True)
    
    # 1. Load Training Data
    train_path = "datasets/train.json"
    if not os.path.exists(train_path):
        raise FileNotFoundError(f"Training dataset not found at {train_path}")
        
    with open(train_path, "r", encoding="utf-8") as f:
        train_data = json.load(f)
        
    texts = [clean_text(f"{item['subject']} {item['body']}") for item in train_data]
    labels = [1 if item["label"] == "phishing" else 0 for item in train_data]
    
    # 2. Vectorization: Word n-grams (1, 2)
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=1,
        max_features=1500,
        sublinear_tf=True
    )
    X = vectorizer.fit_transform(texts)
    
    # 3. Model: Logistic Regression with balanced weighting
    classifier = LogisticRegression(
        C=1.5,
        penalty="l2",
        solver="lbfgs",
        class_weight="balanced",
        random_state=42
    )
    classifier.fit(X, labels)
    
    # 4. In-sample verification
    y_pred = classifier.predict(X)
    acc = accuracy_score(labels, y_pred)
    f1 = f1_score(labels, y_pred, average="weighted")
    print(f"Training Complete. Training Accuracy: {acc:.4f}, Weighted F1: {f1:.4f}")
    
    # 5. Extract top predictive n-grams
    feature_names = vectorizer.get_feature_names_out()
    coefs = classifier.coef_[0]
    top_phish_indices = coefs.argsort()[-15:][::-1]
    top_phish_features = [feature_names[i] for i in top_phish_indices]
    
    # 6. Persist artifacts
    classifier_path = "ai-engine/models/classifier.joblib"
    vectorizer_path = "ai-engine/models/vectorizer.joblib"
    metadata_path = "ai-engine/models/metadata.json"
    
    joblib.dump(classifier, classifier_path)
    joblib.dump(vectorizer, vectorizer_path)
    
    metadata = {
        "model_name": "PhishSense-TFIDF-LogReg-v1",
        "model_version": "1.0.0",
        "trained_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "algorithm": "LogisticRegression (L2, lbfgs, balanced) + TF-IDF (1,2 n-grams)",
        "training_samples_count": len(train_data),
        "classes": ["ham", "phishing"],
        "vocabulary_size": len(vectorizer.vocabulary_),
        "in_sample_accuracy": float(acc),
        "in_sample_f1": float(f1),
        "top_phishing_indicators": top_phish_features
    }
    
    with open(metadata_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
        
    print(f"Model saved to {classifier_path}")
    print(f"Vectorizer saved to {vectorizer_path}")
    print(f"Metadata saved to {metadata_path}")
    print("Top Phishing Features:", top_phish_features[:8])

if __name__ == "__main__":
    train_model()

