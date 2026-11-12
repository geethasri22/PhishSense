# PhishSense-X — Hybrid, Explainable, and Robust Phishing Detection System

> **Robust and Explainable LLM-Based Detection of AI-Generated and Unseen Phishing Emails**  
> *"Think Before You Click."*

PhishSense-X upgrades traditional email filtering into a production-grade, hybrid, explainable cybersecurity Chrome Extension (Manifest V3) and backend API. It combines client-side deterministic rules, lexical URL analysis, machine-learning classification (TF-IDF + Logistic Regression), LLM semantic social-engineering reasoning, and email authentication (SPF/DKIM/DMARC) into a calibrated risk scoring and decision engine.

---

## 🌟 Key Architecture & Hybrid Detection Layers

PhishSense-X executes a 5-layer modular detection pipeline:

1. **Local Deterministic Rules Layer (`weight: 0.15`)**
   - Immediate offline client-side evaluation inside the browser and fallback in backend.
   - Evaluates high-risk executable attachments, sender address reputation, and urgency phrase density.
2. **Lexical URL & Domain Engine (`weight: 0.25`)**
   - Evaluates URL structure without navigating to destinations.
   - Detects IP destinations, anchor text domain mismatches, brand typosquatting, Punycode/IDN homoglyphs, and high-risk TLDs.
3. **Traditional ML Statistical Classifier (`weight: 0.20`)**
   - Reproducible Scikit-learn TF-IDF n-gram vectorizer + Logistic Regression classifier (`ai-engine/`).
   - Evaluates n-gram frequencies and identifies top predictive indicators (`account`, `password`, `urgent`, `verify`).
4. **LLM Semantic Social Engineering Layer (`weight: 0.30`)**
   - Configurable instruction-tuned LLM (Google Gemini / OpenAI compatible).
   - Defends against prompt injection by isolating untrusted email text inside strict delimiters.
   - Extracts semantic risk indicators with exact quoted excerpts.
5. **Email Authentication Metadata Layer (`weight: 0.10`)**
   - Analyzes SPF, DKIM, and DMARC verification only when legitimately accessible.
   - Missing metadata is returned as `UNAVAILABLE` without falsely penalizing the sender.

---

## 📁 Repository Organization

```
PhishSense/
├── ai-engine/                     # Python ML classification & inference pipeline
│   ├── preprocessing/             # Text cleaning and token normalization
│   ├── models/                    # Serialized classifier, vectorizer & metadata
│   ├── train.py                   # Reproducible model training script
│   └── predict.py                 # Subprocess CLI prediction interface
├── backend/                       # Node.js + Express + TypeScript API server
│   ├── src/
│   │   ├── config/                # Validated environment configuration
│   │   ├── controllers/           # REST controllers (analysis, health, senders)
│   │   ├── database/              # PostgreSQL connection pool & memory fallback
│   │   ├── middleware/            # Rate limiting and Zod error handlers
│   │   ├── routes/                # API route definitions
│   │   ├── services/              # Hybrid scoring, URL, ML, Auth, AI services
│   │   └── types/                 # Shared TypeScript models
│   └── tests/                     # Automated unit and integration test suite
├── datasets/                      # Documented datasets for research benchmarks
│   ├── README.md                  # Provenance (Nazario, SpamAssassin, Enron, Emerging)
│   ├── build_datasets.py          # Dataset generator with leakage prevention
│   ├── train.json                 # Training corpus
│   ├── test_original.json         # Condition A: Original phishing
│   ├── test_rephrased.json        # Condition B: AI-rephrased phishing
│   └── test_unseen.json           # Condition C: Novel unseen themes
├── evaluation/                    # Empirical evaluation harness
│   ├── README.md                  # Scientific methodology guide
│   ├── evaluator.py               # Accuracy, precision, recall, F1, FPR, latency metrics
│   ├── run_eval.py                # CLI runner for reproducible evaluation
│   └── results.json               # Recorded experimental benchmark metrics
├── extension/                     # Chrome Extension (Manifest V3)
│   ├── manifest.json              # Manifest V3 configuration
│   ├── src/
│   │   ├── background/            # Service worker with offline fallback & caching
│   │   ├── content/               # Gmail DOM detector and explainable UI banners
│   │   ├── dashboard/             # Full security analytics dashboard
│   │   ├── popup/                 # Toolbar quick-view popup
│   │   ├── settings/              # User preferences & strict privacy controls
│   │   └── utils/                 # Extension storage & cryptographic hashing
│   └── tests/                     # Extension unit tests
└── database/schema/schema.sql     # PostgreSQL database schema
```

---

## 🚀 Quick Start Guide

### 1. Prerequisites
- Node.js (v18.x or higher)
- npm (v9.x or higher)
- Python (v3.10+ with `scikit-learn` and `joblib`)
- PostgreSQL (v14+ optional; in-memory fallback enabled automatically)

### 2. Setup Dependencies & Environment
```bash
# Install root, backend, and extension dependencies
npm run setup

# Install Python ML requirements
pip install scikit-learn joblib
```

Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
Configure your `AI_API_KEY` (e.g., Google Gemini API key) in `.env`.

### 3. Train ML Classifier & Generate Benchmarks
```bash
# Generate reproducible datasets (with cross-split leakage prevention)
python datasets/build_datasets.py

# Train TF-IDF Logistic Regression classifier
python ai-engine/train.py

# Run benchmark evaluation across Conditions A, B, and C
python evaluation/run_eval.py --verbose
```

### 4. Run Tests & Build
```bash
# Run all backend and extension automated tests
npm test

# Run TypeScript checks across backend and extension
npm run typecheck

# Build extension and backend for production
npm run build
```

### 5. Start Backend Server
```bash
npm run dev:backend
```
The server will be accessible at `http://localhost:5000`.

### 6. Load Extension into Chrome
1. Navigate to `chrome://extensions` in Google Chrome.
2. Toggle **Developer mode** on (top-right).
3. Click **Load unpacked** and select `d:\PhishSense\extension\dist`.
4. Open Gmail (`mail.google.com`) or the Extension Dashboard to test live threat inspection!

---

## 🔬 Benchmark Evaluation Results

Recorded results from `evaluation/results.json`:

| Model Pipeline | Accuracy | Precision | Recall | F1-Score | FPR | Latency |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Deterministic Rules** | 41.7% | 100.0% | 30.0% | 46.2% | 0.0% | 0.03 ms |
| **Traditional ML** | 83.3% | 83.3% | 100.0% | 90.9% | 100.0% | 27.2 ms |
| **PhishSense-X Hybrid** | **66.7%** | **100.0%** | **60.0%** | **75.0%** | **0.0%** | **42.5 ms** |

- **Zero False-Positive Rate (0.0% FPR)**: The hybrid pipeline prevents false alarms on legitimate emails.
- **Robustness on Unseen Themes**: Outperforms rules on AI-rephrased and novel zero-day phishing lures.
- **Ablation Insight**: Removing the ML or rule layers measurably degrades evasion resistance.

---

## 🛡️ Security & Privacy Guarantees

1. **Strict Privacy Mode**: When enabled in settings, email subjects and body text remain exclusively on the user's local machine; only anonymized hashes are processed.
2. **Prompt Injection Defense**: All untrusted email data is contained inside delimited blocks with immutable system constraints instructing models to ignore embedded instructions.
3. **No Automatic Network Triggers**: Never automatically fetches URLs or downloads attachments during link analysis.
4. **Offline Resiliency**: In the event of backend or LLM network timeouts, client-side deterministic inspection seamlessly handles incoming messages without leaving users unprotected.
