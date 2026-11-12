# PhishSense-X Datasets Provenance & Benchmark Documentation

This directory contains documented, legally usable training and evaluation datasets for the PhishSense-X Hybrid Phishing Detection System.

## 1. Provenance & Public Corpus Origins

The dataset corpus is derived and adapted from standard, widely cited cybersecurity research corpora:
1. **Nazario Phishing Corpus**: Publicly archived repository of real-world phishing emails collected between 2005–present.
2. **SpamAssassin Public Corpus**: Apache SpamAssassin standardized corpus containing benign (ham) and spam email sets.
3. **Enron Ham Subset**: Benign corporate email communications ensuring representation of standard organizational terminology without security risks.
4. **Curated Emerging Threats (2024–2026)**: Contemporary threat scenarios including AI collaboration lures, cloud document access alerts, multi-factor authentication (MFA) fatigue lures, and enterprise single sign-on (SSO) expiration alerts.

## 2. Benchmark Evaluation Conditions (Section 7)

To evaluate robustness against modern evasive threats without data leakage:

### Test Condition A: Original Phishing & Ham (`test_original.json`)
- Evaluates raw held-out phishing messages and legitimate emails.
- Tests foundational classifier accuracy on known campaign templates.

### Test Condition B: AI-Rephrased Phishing (`test_rephrased.json`)
- Controlled linguistic paraphrases of phishing attacks generated using instruction-tuned LLMs.
- Preserves the underlying malicious intent, deceptive pretext, and credential-harvesting mechanisms while altering n-gram distributions and vocabulary.
- Grouped by origin to prevent cross-split leakage.

### Test Condition C: Unseen Phishing Themes (`test_unseen.json`)
- Evaluation on held-out phishing attack vectors and themes completely unrepresented in the training split.
- Examples: Cloud AI platform credits expiration, decentralized wallet signature confirmation, enterprise collaborative workspace file transfers, IT helpdesk VPN certificate revocation.

## 3. Data Integrity & Leakage Prevention Rules
- Samples are strictly deduplicated by semantic content and normalized text.
- Grouping ensures that an original phishing email and its rephrased counterpart never cross train/test splits.
- All evaluation sets maintain explicit class labels (`phishing` vs `ham`).

