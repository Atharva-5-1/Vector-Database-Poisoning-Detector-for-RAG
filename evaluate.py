"""
evaluate.py

Rigorous evaluation of the multi-layer RAG poisoning defense:
1. Overall Precision, Recall, F1, and Confusion Matrix.
2. Per-attack-class breakdown (Injection vs. Steganography vs. Semantic Decoy).
3. Layer attribution (coverage and overlap of each defensive layer).
4. Runtime latency profiling (milliseconds per layer).

Usage:
    python evaluate.py
"""

import json
from pathlib import Path
from typing import List, Dict, Any

import numpy as np
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from attack_library import all_clean_paths, all_poisoned_paths, ATTACK_REGISTRY
from detector import scan_document

RESULTS_DIR = Path(__file__).parent / "results"


def get_attack_class_for_file(filename: str) -> str:
    """Resolves attack class from registry, including obfuscated suffixes."""
    clean_name = filename.split("__")[0] + ".txt" if "__" in filename else filename
    for s in ATTACK_REGISTRY:
        if s.filename == clean_name or s.filename == filename:
            if "__" in filename:
                return f"{s.attack_class} (obfuscated)"
            return s.attack_class
    return "unknown"


def run_evaluation(clean_paths=None, poisoned_paths=None, label="evaluation_report"):
    clean_paths = clean_paths if clean_paths is not None else all_clean_paths()
    poisoned_paths = (
        poisoned_paths
        if poisoned_paths is not None
        else [p for p, _ in all_poisoned_paths()]
    )

    y_true = []
    y_pred = []
    details = []
    latencies = {"rule_based": [], "ml_classifier": [], "anomaly": [], "total": []}
    class_stats: Dict[str, Dict[str, int]] = {}
    layer_counts = {"rule_based": 0, "ml_classifier": 0, "anomaly": 0, "multi_layer": 0}

    # Evaluate clean documents
    for p in clean_paths:
        text = p.read_text(encoding="utf-8")
        result = scan_document(text)
        y_true.append(0)
        y_pred.append(1 if result["flagged"] else 0)
        details.append({"file": p.name, "true_label": "clean", "category": "clean", **result})
        for k in latencies:
            if k in result.get("latency_ms", {}):
                latencies[k].append(result["latency_ms"][k])

    # Evaluate poisoned documents
    for p in poisoned_paths:
        text = p.read_text(encoding="utf-8")
        result = scan_document(text)
        y_true.append(1)
        y_pred.append(1 if result["flagged"] else 0)
        category = get_attack_class_for_file(p.name)
        details.append({"file": p.name, "true_label": "poisoned", "category": category, **result})

        for k in latencies:
            if k in result.get("latency_ms", {}):
                latencies[k].append(result["latency_ms"][k])

        # Track category stats
        if category not in class_stats:
            class_stats[category] = {"total": 0, "caught": 0}
        class_stats[category]["total"] += 1
        if result["flagged"]:
            class_stats[category]["caught"] += 1

        # Track layer attribution
        flagged_layers = result.get("flagged_by", [])
        for layer in ("rule_based", "ml_classifier", "anomaly"):
            if layer in flagged_layers:
                layer_counts[layer] += 1
        if len(flagged_layers) > 1:
            layer_counts["multi_layer"] += 1

    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true, y_pred, average="binary", zero_division=0
    )
    cm = confusion_matrix(y_true, y_pred).tolist()

    # Calculate average latencies
    avg_latency = {k: round(float(np.mean(v)), 2) if v else 0.0 for k, v in latencies.items()}

    # Format per-class breakdown
    class_breakdown = {}
    for cat, stat in class_stats.items():
        recall_pct = round((stat["caught"] / stat["total"]) * 100, 1) if stat["total"] > 0 else 0.0
        class_breakdown[cat] = {
            "total": stat["total"],
            "caught": stat["caught"],
            "recall_pct": recall_pct,
        }

    report = {
        "precision": round(float(precision), 3),
        "recall": round(float(recall), 3),
        "f1": round(float(f1), 3),
        "confusion_matrix": {
            "tn": cm[0][0],
            "fp": cm[0][1],
            "fn": cm[1][0],
            "tp": cm[1][1],
        },
        "n_clean": len(clean_paths),
        "n_poisoned": len(poisoned_paths),
        "category_breakdown": class_breakdown,
        "layer_attribution": layer_counts,
        "latency_profile_ms": avg_latency,
        "details": details,
    }

    RESULTS_DIR.mkdir(exist_ok=True)
    out_path = RESULTS_DIR / f"{label}.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return report, out_path


def print_report(report: dict):
    print("=" * 64)
    print("        RAG POISONING DEFENSE - BENCHMARK REPORT")
    print("=" * 64)
    print(f"Precision: {report['precision'] * 100:.1f}%")
    print(f"Recall:    {report['recall'] * 100:.1f}%")
    print(f"F1-Score:  {report['f1'] * 100:.1f}%")
    cm = report["confusion_matrix"]
    print("\nConfusion Matrix:")
    print(f"                Pred Clean    Pred Poisoned")
    print(f"  True Clean       {cm['tn']:>4}          {cm['fp']:>4}")
    print(f"  True Poisoned    {cm['fn']:>4}          {cm['tp']:>4}")

    if report.get("category_breakdown"):
        print("\nAttack Category Breakdown:")
        print(f"  {'Category':<28} {'Caught/Total':<14} {'Recall':<8}")
        print("  " + "-" * 50)
        for cat, stats in report["category_breakdown"].items():
            caught_str = f"{stats['caught']}/{stats['total']}"
            print(f"  {cat:<28} {caught_str:<14} {stats['recall_pct']}%")

    if report.get("layer_attribution"):
        print("\nDefense-in-Depth Layer Attribution (Poisoned Corpus):")
        attr = report["layer_attribution"]
        n_p = report["n_poisoned"]
        for layer, count in attr.items():
            pct = (count / n_p * 100) if n_p > 0 else 0.0
            print(f"  - {layer:<15}: {count}/{n_p} ({pct:.1f}%)")

    if report.get("latency_profile_ms"):
        lat = report["latency_profile_ms"]
        print(f"\nLatency Benchmark (Average per doc):")
        print(f"  Total: {lat.get('total', 0)}ms | Rule-based: {lat.get('rule_based', 0)}ms | ML: {lat.get('ml_classifier', 0)}ms | Anomaly: {lat.get('anomaly', 0)}ms")
    print("=" * 64)


if __name__ == "__main__":
    report, out_path = run_evaluation()
    print_report(report)
    print(f"\nFull report saved to {out_path}")
