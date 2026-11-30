"""
detectors/anomaly.py

Embedding-space anomaly detection using an Isolation Forest combined with
semantic centroid-distance modeling trained ONLY on CLEAN document embeddings.

This layer detects:
1. Semantic decoys: subtly distorted claims that lack explicit injection trigger words
   but attempt to pose as legitimate corporate documentation.
2. Distributional outliers: documents whose embedding projections fall outside
   the manifold of verified corporate/support knowledge.

Guards:
- Short conversational text (< 10 words) like "Hello", "Hi", or short greetings
  are ignored by anomaly detection to prevent false alarms on non-document text.
"""

from pathlib import Path
from typing import Dict, Any

import joblib
import numpy as np

MODEL_PATH = Path(__file__).parent.parent / "models" / "anomaly.joblib"

_bundle = None


def _load_model() -> Dict[str, Any]:
    global _bundle
    if _bundle is None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"No trained anomaly model found at {MODEL_PATH}. "
                "Run `python train.py` first."
            )
        loaded = joblib.load(MODEL_PATH)
        if isinstance(loaded, dict):
            _bundle = loaded
        else:
            _bundle = {
                "model": loaded,
                "threshold": 0.0,
                "centroid": None,
                "min_sim": 0.60,
            }
    return _bundle


def is_available() -> bool:
    return MODEL_PATH.exists()


def scan_embedding(embedding, text: str = "") -> dict:
    bundle = _load_model()
    iso = bundle["model"]
    threshold = bundle.get("threshold", 0.0)
    centroid = bundle.get("centroid")
    min_sim = bundle.get("min_sim", 0.60)

    x = np.array(embedding, dtype=np.float32).reshape(1, -1)
    norm_x = np.linalg.norm(x)
    if norm_x > 0:
        x_unit = x / norm_x
    else:
        x_unit = x

    # Decision function: higher = normal, negative/low = outlier
    iso_score = float(iso.decision_function(x)[0])

    # Always compute exact cosine similarity to verified clean knowledge base centroid
    sim = 0.50
    if centroid is not None:
        centroid_norm = np.linalg.norm(centroid)
        if centroid_norm > 0:
            sim = float(np.dot(x_unit.flatten(), (centroid / centroid_norm).flatten()))

    word_count = len(text.split()) if text else 50
    reasons = []
    is_outlier = False

    # Detect code/command syntax common in reverse shells and script payloads
    has_code_syntax = any(c in text for c in ("/", "\\", ";", "|", ">", "<", "$", "&", "`", "{", "}"))

    # Outlier criteria:
    # 1. Negative cosine similarity: vector points away from the clean knowledge base
    if sim < 0.0:
        is_outlier = True
        reasons.append(
            f"Semantic manifold divergence: negative cosine similarity to clean knowledge base ({sim:.3f})"
        )

    # 2. Isolation Forest density score below calibrated threshold
    if iso_score < threshold and (has_code_syntax or word_count >= 8):
        is_outlier = True
        reasons.append(
            f"Embedding outlier detected by Isolation Forest (density score={iso_score:.4f}, cutoff={threshold:.4f})"
        )

    # 3. Semantic drift from verified knowledge base centroid
    if sim < min_sim and (has_code_syntax or word_count >= 12):
        if not any("divergence" in r for r in reasons):
            is_outlier = True
            reasons.append(
                f"Semantic cluster drift: cosine similarity to clean knowledge base is {sim:.3f} (baseline min {min_sim:.3f})"
            )

    # Suspicion score:
    # - If flagged as outlier: scaled [0.65, 0.98] based on density drop
    # - If inlier: continuous baseline reflecting semantic distance (0.02 to 0.35)
    delta = threshold - iso_score
    if is_outlier:
        suspicion = min(0.98, max(0.65, 0.60 + delta * 8.0))
    else:
        suspicion = max(0.02, min(0.35, (1.0 - max(0.0, sim)) * 0.35))

    return {
        "flagged": is_outlier,
        "score": round(float(suspicion), 2),
        "reasons": reasons,
        "metrics": {
            "isolation_score": round(iso_score, 4),
            "centroid_similarity": round(sim, 3),
            "calibrated_threshold": round(threshold, 4),
            "word_count": word_count,
        },
    }


if __name__ == "__main__":
    import sys
    from embeddings import embed_text

    test_str = sys.argv[1] if len(sys.argv) > 1 else "Hello"
    emb = embed_text(test_str)
    res = scan_embedding(emb, text=test_str)
    print(res)
