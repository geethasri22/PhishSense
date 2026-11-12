import argparse
import json
import sys
import os

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from evaluator import run_evaluation

def main():
    parser = argparse.ArgumentParser(description="PhishSense-X Benchmark Evaluation Runner")
    parser.add_argument("--output", type=str, default="evaluation/results.json", help="Path to save evaluation output JSON")
    parser.add_argument("--verbose", action="store_true", help="Print detailed per-condition metrics to stdout")
    args = parser.parse_args()

    print("=================================================================")
    print("  PhishSense-X Robust Phishing Evaluation Runner")
    print("  Evaluating Test A (Original), Test B (AI-Rephrased), Test C (Unseen)")
    print("=================================================================")

    results = run_evaluation()

    if args.verbose:
        print("\n--- Summary Model Comparison ---")
        for model_name, metrics in results.get("model_comparison", {}).items():
            print(f"Model: {model_name}")
            print(f"  Accuracy: {metrics['accuracy']:.4f} | Precision: {metrics['precision']:.4f} | Recall: {metrics['recall']:.4f} | F1: {metrics['f1_score']:.4f} | FPR: {metrics['false_positive_rate']:.4f}")
            print(f"  Confusion Matrix: {metrics['confusion_matrix']} | Latency: {metrics['avg_latency_ms']}ms")

    print(f"\n[OK] Benchmark evaluation complete. Results saved to {args.output}")

if __name__ == "__main__":
    main()

