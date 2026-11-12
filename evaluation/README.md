# PhishSense-X Scientific Evaluation Methodology

This directory contains the reproducible benchmark evaluation harness for evaluating phishing detection against:
1. **Original Phishing Attacks (Test A)**: Known templates from standard benchmark corpora.
2. **AI-Rephrased Phishing Attacks (Test B)**: Controlled linguistic paraphrases preserving malicious intent with evasive phrasing.
3. **Unseen Phishing Themes (Test C)**: Novel attack vectors held out entirely from training (AI platform credits, collaborative workspaces, Web3 seed phrases, Zero Trust VPNs).

## Reproducing Evaluation Results

Ensure dependencies are installed and the ML model is trained:
```bash
python ai-engine/train.py
```

Run the benchmark evaluation harness:
```bash
python evaluation/run_eval.py --verbose
```

The evaluator outputs results to `evaluation/results.json` reporting:
- Precision, Recall, F1-Score, False Positive Rate (FPR), Accuracy
- Confusion Matrix (`[[TN, FP], [FN, TP]]`)
- Inference Latency (ms per email)
- Model ablation comparisons (Hybrid vs. Hybrid-without-ML vs. Hybrid-without-Rules)

