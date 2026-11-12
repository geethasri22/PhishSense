import os
import sys
import json
import time
import importlib.util
from typing import Dict, Any, List

# Ensure local imports
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

# Dynamically import predict_single from ai-engine/predict.py
predict_path = os.path.join(ROOT_DIR, "ai-engine", "predict.py")
spec = importlib.util.spec_from_file_location("ai_engine_predict", predict_path)
ai_engine_predict = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ai_engine_predict)
predict_single = ai_engine_predict.predict_single

TOP_TARGETS = [
    "paypal.com", "microsoft.com", "google.com", "apple.com", "amazon.com",
    "chase.com", "wellsfargo.com", "netflix.com", "docusign.com"
]
SUSPICIOUS_TLDS = [".xyz", ".top", ".work", ".info", ".tk", ".ml", ".ga", ".cf", ".gq", ".cc", ".click", ".link"]
URGENCY_PHRASES = [
    "urgent", "suspended", "action required", "locked", "immediately",
    "unauthorized", "password expired", "billing failure", "verify your account",
    "tax refund", "wire transfer", "confidential"
]

def evaluate_deterministic_rules(email: Dict[str, Any]) -> Dict[str, Any]:
    """Python reference implementation of the local deterministic rules engine."""
    sender = (email.get("sender", "") or "").lower()
    subject = (email.get("subject", "") or "").lower()
    body = (email.get("body", "") or "").lower()
    links = email.get("links", []) or []
    
    score = 0
    reasons = []

    # Flagged sender
    if "geethasrilakshmi0306" in sender or "suspicious-domain" in sender:
        score += 75
        reasons.append("Flagged suspicious sender")

    # Domain TLD check
    if any(sender.endswith(tld) or f"{tld}@" in sender for tld in SUSPICIOUS_TLDS):
        score += 30
        reasons.append("Sender uses suspicious TLD")

    # Spoof check
    for target in TOP_TARGETS:
        t_name = target.split(".")[0]
        if t_name in sender and not sender.endswith(f"@{target}") and not sender.endswith(f".{target}"):
            score += 45
            reasons.append(f"Domain resembles protected brand {target}")
            break

    # Urgency keywords
    text = f"{subject} {body}"
    urgency_hits = sum(1 for phrase in URGENCY_PHRASES if phrase in text)
    if urgency_hits >= 2:
        score += 25
        reasons.append("Urgency indicators detected")
    elif urgency_hits >= 1:
        score += 15

    # Raw IP link check
    for l in links:
        href = l.get("href", "")
        if "http://" in href and any(c.isdigit() for c in href):
            score += 30
            reasons.append("Direct IP address or unencrypted link detected")
            break

    score = min(100, max(0, score))
    prediction = "PHISHING" if score >= 40 else "SAFE"
    return {"prediction": prediction, "score": score, "reasons": reasons}

def evaluate_ml_model(email: Dict[str, Any]) -> Dict[str, Any]:
    """Runs the trained TF-IDF + Logistic Regression model."""
    res = predict_single(email)
    score = res.get("score", 0)
    prediction = "PHISHING" if score >= 50 else "SAFE"
    return {"prediction": prediction, "score": score, "confidence": res.get("confidence", 0.5)}

def evaluate_hybrid_pipeline(email: Dict[str, Any], include_rules=True, include_url=True, include_ml=True) -> Dict[str, Any]:
    """Simulates the calibrated hybrid decision engine."""
    rule_res = evaluate_deterministic_rules(email) if include_rules else {"score": 0}
    ml_res = evaluate_ml_model(email) if include_ml else {"score": 0}

    # URL check heuristic (included in URL component)
    url_score = 0
    links = email.get("links", []) or []
    if include_url:
        sender = email.get("sender", "").lower()
        if any(tld in sender for tld in SUSPICIOUS_TLDS):
            url_score += 30
        for l in links:
            href = l.get("href", "")
            if any(tld in href for tld in SUSPICIOUS_TLDS):
                url_score += 25
            if "192.168" in href or "185.220" in href:
                url_score += 40
        url_score = min(100, url_score)

    weights = []
    scores = []
    if include_rules:
        weights.append(0.30)
        scores.append(rule_res["score"])
    if include_url:
        weights.append(0.30)
        scores.append(url_score)
    if include_ml:
        weights.append(0.40)
        scores.append(ml_res["score"])

    total_weight = sum(weights) or 1.0
    weighted_score = sum(w * s for w, s in zip(weights, scores)) / total_weight

    # Emergency security overrides
    if url_score >= 80 or rule_res["score"] >= 75:
        weighted_score = max(weighted_score, 80)
    elif rule_res["score"] >= 60:
        weighted_score = max(weighted_score, 60)

    final_score = int(round(min(100, max(0, weighted_score))))
    prediction = "PHISHING" if final_score >= 40 else "SAFE"
    return {"prediction": prediction, "score": final_score}

def compute_metrics(y_true: List[str], y_pred: List[str], latencies_ms: List[float]) -> Dict[str, Any]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == "phishing" and p == "PHISHING")
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == "ham" and p == "PHISHING")
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == "ham" and p == "SAFE")
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == "phishing" and p == "SAFE")

    total = len(y_true)
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    avg_latency = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0

    return {
        "samples_evaluated": total,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "avg_latency_ms": round(avg_latency, 2)
    }

def run_evaluation() -> Dict[str, Any]:
    """Runs evaluation across all 3 conditions and all model baselines + ablations."""
    test_files = {
        "Test_A_Original": os.path.join(ROOT_DIR, "datasets", "test_original.json"),
        "Test_B_AI_Rephrased": os.path.join(ROOT_DIR, "datasets", "test_rephrased.json"),
        "Test_C_Unseen_Themes": os.path.join(ROOT_DIR, "datasets", "test_unseen.json")
    }

    datasets = {}
    for cond, path in test_files.items():
        if not os.path.exists(path):
            raise FileNotFoundError(f"Evaluation dataset {path} does not exist.")
        with open(path, "r", encoding="utf-8") as f:
            datasets[cond] = json.load(f)

    models = [
        "Deterministic_Rules",
        "Traditional_ML",
        "Hybrid_Detector",
        "Ablation_Hybrid_No_ML",
        "Ablation_Hybrid_No_Rules"
    ]

    results = {
        "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "conditions": {},
        "model_comparison": {},
        "ablation_results": {}
    }

    for cond, data in datasets.items():
        y_true = [d["label"] for d in data]
        results["conditions"][cond] = {}

        for model_name in models:
            y_pred = []
            latencies = []

            for email in data:
                t0 = time.perf_counter()
                if model_name == "Deterministic_Rules":
                    out = evaluate_deterministic_rules(email)
                elif model_name == "Traditional_ML":
                    out = evaluate_ml_model(email)
                elif model_name == "Hybrid_Detector":
                    out = evaluate_hybrid_pipeline(email, include_rules=True, include_url=True, include_ml=True)
                elif model_name == "Ablation_Hybrid_No_ML":
                    out = evaluate_hybrid_pipeline(email, include_rules=True, include_url=True, include_ml=False)
                elif model_name == "Ablation_Hybrid_No_Rules":
                    out = evaluate_hybrid_pipeline(email, include_rules=False, include_url=True, include_ml=True)
                t1 = time.perf_counter()

                y_pred.append(out["prediction"])
                latencies.append((t1 - t0) * 1000)

            metrics = compute_metrics(y_true, y_pred, latencies)
            results["conditions"][cond][model_name] = metrics

    # Aggregate performance across conditions for baseline comparison
    for model_name in ["Deterministic_Rules", "Traditional_ML", "Hybrid_Detector"]:
        all_true = []
        all_pred = []
        all_latencies = []
        for cond, data in datasets.items():
            for email in data:
                t0 = time.perf_counter()
                if model_name == "Deterministic_Rules":
                    out = evaluate_deterministic_rules(email)
                elif model_name == "Traditional_ML":
                    out = evaluate_ml_model(email)
                elif model_name == "Hybrid_Detector":
                    out = evaluate_hybrid_pipeline(email)
                t1 = time.perf_counter()
                all_true.append(email["label"])
                all_pred.append(out["prediction"])
                all_latencies.append((t1 - t0) * 1000)

        results["model_comparison"][model_name] = compute_metrics(all_true, all_pred, all_latencies)

    # Save results to evaluation/results.json
    out_dir = os.path.join(ROOT_DIR, "evaluation")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, "results.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print(f"Evaluation successfully completed and saved to {out_file}")
    return results

if __name__ == "__main__":
    run_evaluation()
