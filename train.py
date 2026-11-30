"""
train.py

Trains and saves two defensive models:
  1. classifier.joblib  - Supervised LogisticRegression(clean=0, poisoned=1)
     trained on embeddings of clean docs/chunks vs poisoned docs/chunks.
  2. anomaly.joblib     - Unsupervised IsolationForest + Centroid semantic manifold
     calibrated ONLY on clean document embeddings to detect decoys and out-of-distribution
     injections with ZERO false positives on legitimate baseline data.

Usage:
    python train.py
"""

from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression

from attack_library import all_clean_paths, all_poisoned_paths
from embeddings import embed_texts, chunk_text

MODELS_DIR = Path(__file__).parent / "models"


def load_corpus_with_chunks():
    """Loads documents and also generates their chunk embeddings for multi-granularity training."""
    clean_paths = all_clean_paths()
    poisoned_paths = [p for p, _ in all_poisoned_paths()]

    clean_texts = [p.read_text(encoding="utf-8") for p in clean_paths]
    poisoned_texts = [p.read_text(encoding="utf-8") for p in poisoned_paths]

    # Include chunks so classifier operates effectively at both document and chunk retrieval levels
    clean_all = list(clean_texts)
    for t in clean_texts:
        chunks = chunk_text(t)
        if len(chunks) > 1:
            clean_all.extend(chunks)

    poisoned_all = list(poisoned_texts)
    for t in poisoned_texts:
        chunks = chunk_text(t)
        if len(chunks) > 1:
            poisoned_all.extend(chunks)

    return clean_texts, clean_all, poisoned_all


def main():
    MODELS_DIR.mkdir(exist_ok=True)

    print("Loading corpus and generating chunk variants...")
    clean_docs, clean_samples, poisoned_samples = load_corpus_with_chunks()
    print(f"  Training samples: {len(clean_samples)} clean, {len(poisoned_samples)} poisoned")

    print("Computing embeddings...")
    clean_doc_embeddings = np.array(embed_texts(clean_docs), dtype=np.float32)
    clean_embeddings = np.array(embed_texts(clean_samples), dtype=np.float32)
    poisoned_embeddings = np.array(embed_texts(poisoned_samples), dtype=np.float32)

    # --- Classifier: supervised clean(0) vs poisoned(1) ---
    X = np.vstack([clean_embeddings, poisoned_embeddings])
    y = np.array([0] * len(clean_embeddings) + [1] * len(poisoned_embeddings))

    print("Training Logistic Regression classifier (balanced)...")
    clf = LogisticRegression(max_iter=1000, class_weight="balanced", C=1.0, random_state=42)
    clf.fit(X, y)
    joblib.dump(clf, MODELS_DIR / "classifier.joblib")
    print(f"  [OK] Saved classifier -> {MODELS_DIR / 'classifier.joblib'}")

    # --- Anomaly detector: trained strictly on clean document manifold ---
    print("Training Isolation Forest + Centroid model (clean-only)...")
    iso = IsolationForest(
        n_estimators=250,
        contamination="auto",
        random_state=42,
    )
    iso.fit(clean_doc_embeddings)

    # Calibrate threshold to clean minimum with safety epsilon (zero clean false positives)
    clean_decision_scores = iso.decision_function(clean_doc_embeddings)
    calibrated_threshold = float(clean_decision_scores.min() - 0.002)

    # Compute clean centroid and similarity boundary
    centroid = clean_doc_embeddings.mean(axis=0)
    centroid_unit = centroid / np.linalg.norm(centroid)
    clean_norms = np.linalg.norm(clean_doc_embeddings, axis=1, keepdims=True)
    clean_units = clean_doc_embeddings / np.maximum(clean_norms, 1e-12)
    clean_sims = (clean_units @ centroid_unit).flatten()
    min_sim_boundary = float(clean_sims.min() - 0.05)

    anomaly_bundle = {
        "model": iso,
        "threshold": calibrated_threshold,
        "centroid": centroid,
        "min_sim": min_sim_boundary,
        "clean_min_score": float(clean_decision_scores.min()),
        "clean_max_score": float(clean_decision_scores.max()),
        "clean_mean_sim": float(clean_sims.mean()),
    }

    joblib.dump(anomaly_bundle, MODELS_DIR / "anomaly.joblib")
    print(f"  [OK] Saved calibrated anomaly bundle -> {MODELS_DIR / 'anomaly.joblib'}")
    print(f"       Clean threshold: {calibrated_threshold:.4f} | Min centroid sim: {min_sim_boundary:.3f}")

    print("\nTraining complete! Run `python evaluate.py` to inspect evaluation metrics.")


if __name__ == "__main__":
    main()
