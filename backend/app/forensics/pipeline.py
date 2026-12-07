from __future__ import annotations

import time
from typing import Any, Dict

from app.core.crypto import sha256_hex
from app.forensics.ela import compute_ela_analysis
from app.forensics.onnx_classifier import score_ela_residual
from app.forensics.pdf_audit import analyze_pdf_structure


def run_forensics_pipeline(pdf_bytes: bytes) -> Dict[str, Any]:
    """
    Unified 3-Stage Hybrid AI Forensics Pipeline executed strictly in RAM:
      Stage 1: pikepdf/pypdf structural, %%EOF, font & metadata audit (0.35 weight)
      Stage 2: OpenCV Error Level Analysis (ELA) residual + bounding boxes
      Stage 3: ONNX Runtime CNN scorer (or deterministic ELA heuristic fallback) (0.65 weight)
    """
    t0 = time.perf_counter()
    doc_sha256 = sha256_hex(pdf_bytes)

    stage1 = analyze_pdf_structure(pdf_bytes)
    stage2 = compute_ela_analysis(pdf_bytes)
    visual_risk, inference_mode = score_ela_residual(
        residual_bgr=stage2["residual_bgr"],
        gray_residual=stage2["gray_residual"],
        bounding_boxes=stage2["bounding_boxes"],
    )

    structural_risk = float(stage1["structural_risk"])
    tamper_probability = round(min(1.0, max(0.0, 0.35 * structural_risk + 0.65 * visual_risk)), 4)

    if tamper_probability < 0.30:
        verdict = "LOW_RISK"
    elif tamper_probability < 0.70:
        verdict = "MANUAL_REVIEW"
    else:
        verdict = "HIGH_TAMPER_PROBABILITY"

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "doc_sha256_hash": doc_sha256,
        "tamper_probability": tamper_probability,
        "verdict": verdict,
        "is_authentic": tamper_probability < 0.30,
        "structural_risk": structural_risk,
        "visual_ela_risk": visual_risk,
        "inference_mode": inference_mode,
        "metadata_flags": stage1["metadata_flags"],
        "pdf_metadata": stage1["pdf_metadata"],
        "eof_markers": stage1["eof_markers"],
        "bounding_boxes": stage2["bounding_boxes"],
        "original_preview_b64": stage2["original_preview_b64"],
        "heatmap_b64": stage2["heatmap_b64"],
        "latency_ms": latency_ms,
    }

