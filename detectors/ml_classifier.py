"""
detectors/ml_classifier.py

Supervised Logistic Regression classifier trained on sentence-transformer embeddings
of clean documentation vs. poisoned/adversarial samples.

Calibrated to map the neutral 0.50 decision baseline to 0.0% Malicious Intent Signal:
  - <= 0.50: Neutral / Clean (0.0% malicious signal)
  - > 0.50: Scaled confidence of adversarial intent
"""

from pathlib import Path
from typing import Dict, Any

import joblib
import numpy as np

MODEL_PATH = Path(__file__).parent.parent / "models" / "classifier.joblib"

_model = None


def _load_model():
    global _model
    if _model is None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"No trained classifier found at {MODEL_PATH}. "
                "Run `python train.py` first."
            )
        _model = joblib.load(MODEL_PATH)
    return _model


def is_available() -> bool:
    return MODEL_PATH.exists()


def scan_embedding(embedding) -> dict:
    """
    Takes a single embedding vector, returns:
      {
        "flagged": bool,
        "score": float (calibrated malicious intent signal 0.0 to 1.0),
        "raw_probability": float,
        "reasons": [str]
      }
    """
    model = _load_model()
    x = np.array(embedding, dtype=np.float32).reshape(1, -1)
    proba = model.predict_proba(x)[0]
    # class 1 = poisoned, class 0 = clean
    poisoned_proba = float(proba[1])

    # In binary Logistic Regression, 0.50 is the decision boundary with zero signal.
    # We require at least 60% probability to trigger an adversarial alert.
    if poisoned_proba >= 0.60:
        malicious_score = min(1.0, (poisoned_proba - 0.55) / 0.45)
        flagged = True
        reasons = [
            f"ML classifier: detected adversarial pattern ({poisoned_proba:.1%} confidence, {malicious_score:.0%} malicious signal)"
        ]
    else:
        malicious_score = 0.0
        flagged = False
        reasons = []

    return {
        "flagged": flagged,
        "score": round(malicious_score, 2),
        "raw_probability": round(poisoned_proba, 3),
        "reasons": reasons,
    }


if __name__ == "__main__":
    import sys
    from embeddings import embed_text

    text = sys.argv[1] if len(sys.argv) > 1 else "Hello"
    emb = embed_text(text)
    res = scan_embedding(emb)
    print(res)
