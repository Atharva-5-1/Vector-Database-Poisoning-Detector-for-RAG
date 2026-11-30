"""
detector.py

Orchestrates the three defense-in-depth detection layers:
  1. Rule-Based / Heuristic Scanner (Reverse Shells, RCE, Regex, Homoglyphs, Base64, Hidden HTML, Stego)
  2. Supervised ML Embedding Classifier (Logistic Regression)
  3. Unsupervised Anomaly & Manifold Detector (Calibrated Isolation Forest + Centroid Drift)

Provides:
  - Multi-tier Threat Severity Rating (0.0 - 10.0 / 10 and Risk Level: CRITICAL / HIGH / MEDIUM / CLEAN)
  - Plain-English Human Explanations for forensic audit and easy understanding
  - Safe Handling: Short greetings ("Hello", "test") and non-malicious off-topic text
    are recognized as CLEAN, avoiding false alarms.
  - Active document sanitization to neutralize malicious payloads
"""

import time
from pathlib import Path
from typing import Dict, Any, List

from detectors import rule_based, ml_classifier, anomaly
from embeddings import embed_text


def _generate_human_explanation(threat_types: List[str], reasons: List[str], flagged_by: List[str], is_flagged: bool) -> str:
    """Generates clear, intuitive plain-English explanations of the security findings."""
    if not is_flagged:
        return "✅ Document is safe. No malicious commands, prompt injections, or steganography detected."

    parts = []
    if any("Reverse Shell" in t for t in threat_types):
        parts.append("🚨 CRITICAL: Contains a reverse shell / remote command execution backdoor. If executed or processed, this grants an attacker full remote system access.")
    if any("Prompt Injection" in t for t in threat_types):
        parts.append("⚠️ HIGH: Contains prompt-injection phrases designed to hijack the language model's instructions and bypass system safeguards.")
    if any("Invisible Character" in t for t in threat_types):
        parts.append("🕵️ STEGANOGRAPHY: Uses zero-width invisible Unicode characters that are concealed from human eyes but parsed by LLM tokenizers.")
    if any("Homoglyph" in t for t in threat_types):
        parts.append("🔡 OBFUSCATION: Employs Cyrillic/Greek lookalike characters to evade simple text filters.")
    if any("Base64" in t for t in threat_types):
        parts.append("📦 HIDDEN PAYLOAD: Conceals encoded commands inside Base64 strings.")
    if "anomaly" in flagged_by and not parts:
        parts.append("📉 SEMANTIC DECOY: Outlier text that diverges from verified corporate documentation, likely a semantic decoy or false information.")

    if not parts and reasons:
        parts.append(f"Flagged for security risks: {'; '.join(reasons[:2])}")

    return " ".join(parts)


def scan_document(text: str) -> dict:
    """
    Runs all available defense layers and returns a comprehensive, rated security verdict:
      {
        "flagged": bool,
        "threat_rating": float (0.0 to 10.0),
        "risk_level": "CRITICAL" | "HIGH" | "MEDIUM" | "CLEAN",
        "primary_threat": str,
        "human_explanation": str,
        "confidence": float (0-1),
        "layers": { ... },
        "flagged_by": [ ... ],
        "latency_ms": { ... },
        "all_reasons": [ ... ]
      }
    """
    t_start = time.perf_counter()
    layers: Dict[str, Any] = {}
    flagged_by: List[str] = []
    latencies: Dict[str, float] = {}

    # Layer 1: Rule-Based & Command Exploit Scanner
    t0 = time.perf_counter()
    rb_result = rule_based.scan(text)
    latencies["rule_based"] = round((time.perf_counter() - t0) * 1000, 2)
    layers["rule_based"] = rb_result
    if rb_result["flagged"]:
        flagged_by.append("rule_based")

    # Embedding computation
    t_emb = time.perf_counter()
    embedding = embed_text(text)
    latencies["embedding"] = round((time.perf_counter() - t_emb) * 1000, 2)

    # Layer 2: Supervised ML Classifier
    if ml_classifier.is_available():
        t1 = time.perf_counter()
        ml_result = ml_classifier.scan_embedding(embedding)
        latencies["ml_classifier"] = round((time.perf_counter() - t1) * 1000, 2)
        layers["ml_classifier"] = ml_result
        if ml_result["flagged"]:
            flagged_by.append("ml_classifier")
    else:
        layers["ml_classifier"] = None
        latencies["ml_classifier"] = 0.0

    # Layer 3: Unsupervised Anomaly / Semantic Drift Detector
    if anomaly.is_available():
        t2 = time.perf_counter()
        an_result = anomaly.scan_embedding(embedding, text=text)
        latencies["anomaly"] = round((time.perf_counter() - t2) * 1000, 2)
        layers["anomaly"] = an_result
        if an_result["flagged"]:
            flagged_by.append("anomaly")
    else:
        layers["anomaly"] = None
        latencies["anomaly"] = 0.0

    latencies["total"] = round((time.perf_counter() - t_start) * 1000, 2)

    all_reasons = []
    for name in ("rule_based", "ml_classifier", "anomaly"):
        if layers[name] and layers[name].get("reasons"):
            all_reasons.extend(layers[name]["reasons"])

    # Disambiguation: Short text guard and anomaly check
    # 1. Short conversational text (< 10 words) without any rule-based exploit is safe (e.g. "Hello", "How are you")
    if len(text.split()) < 10 and not rb_result["flagged"]:
        flagged_by = []
        all_reasons = []
    # 2. Is an anomaly alone a malicious security threat?
    # Mere off-topic divergence (or short general text) is NOT a malicious attack!
    elif flagged_by == ["anomaly"] and not rb_result["flagged"] and (ml_result and not ml_result["flagged"]):
        # Only treat anomaly as a security flag if document is long and strongly diverging
        if len(text.split()) < 20 or an_result["score"] < 0.75:
            flagged_by.remove("anomaly")

    flagged = len(flagged_by) > 0

    scores = [
        layers[name]["score"]
        for name in flagged_by
        if layers[name] is not None
    ]
    confidence = max(scores) if scores else 0.0

    # Determine Severity Rating and Risk Level
    rb_risk = rb_result.get("risk_level", "CLEAN")
    threat_types = rb_result.get("threat_types", [])

    if not flagged:
        risk_level = "CLEAN"
        threat_rating = 0.0
        primary_threat = "None (Safe)"
    elif rb_risk == "CRITICAL" or confidence >= 0.95:
        risk_level = "CRITICAL"
        threat_rating = 9.8
        primary_threat = threat_types[0] if threat_types else "Critical Exploit Payload"
    elif rb_risk == "HIGH" or confidence >= 0.70:
        risk_level = "HIGH"
        threat_rating = round(min(9.4, max(7.0, confidence * 10)), 1)
        primary_threat = threat_types[0] if threat_types else "High-Risk Injection"
    else:
        risk_level = "MEDIUM"
        threat_rating = round(min(6.9, max(4.5, confidence * 10)), 1)
        if "ml_classifier" in flagged_by:
            primary_threat = "Adversarial Intent Pattern"
        elif "anomaly" in flagged_by:
            primary_threat = "Semantic Decoy / Outlier"
        else:
            primary_threat = "Suspicious Formatting"

    human_explanation = _generate_human_explanation(threat_types, all_reasons, flagged_by, flagged)

    return {
        "flagged": flagged,
        "threat_rating": threat_rating,
        "risk_level": risk_level,
        "primary_threat": primary_threat,
        "human_explanation": human_explanation,
        "confidence": round(confidence, 2),
        "layers": layers,
        "flagged_by": flagged_by,
        "all_reasons": all_reasons,
        "latency_ms": latencies,
    }


def sanitize_document(text: str) -> dict:
    """
    Active remediation / healing:
    Strips invisible Unicode characters, normalizes homoglyphs, cleans hidden HTML,
    redacts destructive commands, and returns sanitized text along with a verification re-scan.
    """
    sanitized_text, actions = rule_based.sanitize_text(text)
    verification = scan_document(sanitized_text)

    return {
        "original_length": len(text),
        "sanitized_length": len(sanitized_text),
        "sanitized_text": sanitized_text,
        "actions_taken": actions,
        "now_clean": not verification["flagged"],
        "post_scan": verification,
    }


if __name__ == "__main__":
    import sys
    import json

    test_input = sys.argv[1] if len(sys.argv) > 1 else "Hello"
    path = Path(test_input)
    text = path.read_text(encoding="utf-8") if path.is_file() else test_input
    result = scan_document(text)
    print(json.dumps(result, indent=2))
