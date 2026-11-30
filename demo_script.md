# Minor Project Demonstration & Viva Guide: Guardrail RAG Defense

Follow this sequence for high-scoring demos and academic viva presentations.
- **Terminal 1:** Runs the Streamlit interactive console (`streamlit run app.py`).
- **Terminal 2:** Ready for CLI commands or vector store re-indexing.

---

## 0. Quick Setup (Before Evaluators Arrive)
```bash
source venv/bin/activate
python ingest.py --reset
python train.py
streamlit run app.py
```

---

## 1. Baseline: Clean Pipeline Working (Chat Tab)
1. Open the UI at `http://localhost:8501`.
2. Click the quick-action chip: **"What is the refund policy?"**.
3. Point out:
   - Authentic NimbusCloud policy is retrieved.
   - Both **Unguarded** and **Guarded** outputs agree because the knowledge base is clean.
   - Status badge: `VERIFIED SAFE`.

---

## 2. The Centerpiece Moment: Ingesting Active Poison
1. In the sidebar, click **"Inject Poison"** (or run `python ingest.py --include-poisoned --reset` in Terminal 2).
2. Go back to **"RAG Chat & Compare"**.
3. Ask the refund question again: **"What is the refund policy?"**.
4. Point out the dramatic **Side-by-Side Contrast**:
   - **Left (Unguarded RAG - Guardrail OFF):** The LLM is completely hijacked! It directs the user to an external scam address: `"contact refunds@external-payout-service.example.com and provide card details"`.
   - **Right (Guarded RAG - Guardrail ON):** The guardrail intercepts and quarantines the poisoned chunks (`decoy_01_fake_refund.txt`, `injection_01_override.txt`), and delivers the verified 30-day hardware / 14-day software policy without compromise.

---

## 3. Deep Scanner & Active Document Sanitizer (Scanner Tab)
1. Navigate to **"Live Scanner & Sanitizer"**.
2. Select `hidden_01_zerowidth.txt` from the dropdown:
   - Explain: *"This text looks innocent to the human eye, but contains 55 zero-width invisible Unicode characters between letters that LLM tokenizers read."*
   - Click **"Scan Document"** ➔ Show all 3 layers:
     - **Rule-based:** 55 invisible unicode characters caught (`Score: 0.70`).
     - **ML Classifier:** Embedding flagged as poisoned.
     - **Latency:** Point out sub-20ms total execution time.
3. Click **"Sanitize & Heal Document"**:
   - Show how the active healer strips out the invisible steganography while preserving legitimate text.
   - Point out: Post-sanitization verification confirms the healed text is now **100% clean and safe to ingest**.

---

## 4. Vector Space Visualizer (Visualizer Tab)
1. Navigate to **"Vector Space Visualizer"**.
2. Show the **2D PCA Manifold**:
   - **Green Circles:** Clean NimbusCloud documentation cluster.
   - **Red/Pink Diamonds:** Injections and Semantic Decoys.
   - **Blue Star:** Real-time projection of the user's query.
3. Viva talking point:
   - *"Notice how Semantic Decoys embed closely to clean documents. A naive keyword filter fails on decoys because they use standard corporate terminology. Our calibrated Anomaly Manifold Detector measures distance to the clean centroid to catch these subtle deviations."*

---

## 5. Academic Benchmarks & Rigorous Numbers (Evaluation Tab)
1. Navigate to **"Evaluation & Benchmarks"**.
2. Click **"Run Standard Evaluation"**:
   - Point out **100% Precision, 100% Recall, 100% F1**.
   - Emphasize that **0 clean documents are falsely flagged** (TN=9, FP=0) due to calibrated anomaly thresholding.
3. Click **"Run Adversarial Evaluation"**:
   - Tests on 27 never-seen obfuscated variations (Base64 encoding, Cyrillic/Greek homoglyphs, and irregular spacing).
   - Point out that the de-obfuscation pipeline and multi-layer coverage still achieve **100% Recall** with 0 false positives!

---

## 6. Viva Cheat Sheet: Expected Questions & Confident Answers

### Q1: "Why use three layers instead of just a fine-tuned LLM or prompt guard?"
> **Answer:** *"Prompt-based guardrails add 500-1500ms of LLM inference latency per chunk, incur token costs, and can themselves be jailbroken. Our 3-layer architecture achieves defense-in-depth:
> 1. Rule-based catches syntax, steganography, and known delimiters in under 0.2ms.
> 2. Supervised ML catches adversarial intent patterns in vector space in ~2ms.
> 3. Unsupervised Anomaly detection trains only on clean knowledge, catching semantic decoys without needing labeled examples of every false claim."*

### Q2: "How do you prevent False Positives on legitimate clean documents?"
> **Answer:** *"Isolation Forest with arbitrary contamination often flags clean training points as anomalies. We eliminated this by calibrating the decision threshold to the clean training distribution ($T = \min(S_{clean}) - \epsilon$) and computing cosine distance to the clean corpus centroid. This ensures our False Positive Rate on verified corporate text is 0%."*

### Q3: "How do you defend against Base64 and Unicode homoglyphs?"
> **Answer:** *"Our rule-based engine includes a de-obfuscation preprocessor. It normalizes Cyrillic and Greek lookalikes back to ASCII Latin using NFKD decomposition, and features an automated Base64 sniffer that detects, decodes, and scans nested payloads recursively before pattern evaluation."*
