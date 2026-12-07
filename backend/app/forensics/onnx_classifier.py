from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

import cv2
import numpy as np

from app.config import get_settings

try:
    import onnxruntime as ort
except ImportError:  # pragma: no cover
    ort = None


def _preprocess_for_cnn(residual_bgr: np.ndarray) -> np.ndarray:
    resized = cv2.resize(residual_bgr, (256, 256), interpolation=cv2.INTER_AREA)
    rgb = cv2.cvtColor(resized, cv2.COLOR_BGR2RGB).astype(np.float32) / 255.0
    mean = np.array([0.485, 0.456, 0.406], dtype=np.float32)
    std = np.array([0.229, 0.224, 0.225], dtype=np.float32)
    norm = (rgb - mean) / std
    chw = np.transpose(norm, (2, 0, 1))
    return np.expand_dims(chw, axis=0)


def _deterministic_ela_heuristic(
    gray_residual: np.ndarray,
    bounding_boxes: List[Dict[str, Any]],
) -> float:
    """
    Deterministic OpenCV ELA statistical variance + local block z-score anomaly scorer.
    Detects localized high-contrast compression anomalies (e.g., pasted marks/photos)
    while remaining low on uniform clean vector/scanned documents.
    """
    h, w = gray_residual.shape
    grid_h, grid_w = 16, 16
    bh, bw = max(1, h // grid_h), max(1, w // grid_w)

    block_means: List[float] = []
    for r in range(grid_h):
        for c in range(grid_w):
            block = gray_residual[r * bh : (r + 1) * bh, c * bw : (c + 1) * bw]
            if block.size > 0:
                block_means.append(float(np.mean(block)))

    arr = np.array(block_means, dtype=np.float32)
    # Compare active blocks against the global block distribution with a stable floor
    # so blank white document margins (mean=0) don't inflate z-scores on clean text lines.
    baseline_mean = float(np.mean(arr))
    baseline_std = max(8.0, float(np.std(arr)))
    z_scores = (arr - baseline_mean) / baseline_std
    max_z = float(np.max(z_scores))
    high_z_blocks = int(np.sum(z_scores > 3.0))

    max_roi_mean = max((b["mean_residual"] for b in bounding_boxes), default=0.0)
    box_intensity = min(0.55, max(0.0, (max_roi_mean - 25.0) / 22.0))
    box_count_comp = min(0.35, len(bounding_boxes) * 0.28)
    z_score_comp = min(0.35, max(0.0, (max_z - 2.2) / 6.0))
    cluster_comp = min(0.20, high_z_blocks * 0.03)

    score = box_intensity + box_count_comp + z_score_comp + cluster_comp
    return round(min(1.0, max(0.0, score)), 4)


def score_ela_residual(
    residual_bgr: np.ndarray,
    gray_residual: np.ndarray,
    bounding_boxes: List[Dict[str, Any]],
) -> Tuple[float, str]:
    """
    Stage 3: Run ONNX CNN inference if trained model exists; otherwise use deterministic
    OpenCV ELA statistical variance + local z-score fallback.
    """
    settings = get_settings()
    model_path = Path(settings.ONNX_MODEL_PATH)

    if ort is not None and model_path.exists():
        try:
            session = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
            input_name = session.get_inputs()[0].name
            tensor = _preprocess_for_cnn(residual_bgr)
            outputs = session.run(None, {input_name: tensor})
            logits = np.array(outputs[0]).flatten()
            if logits.size == 1:
                prob = float(1.0 / (1.0 + np.exp(-logits[0])))
            else:
                exp = np.exp(logits - np.max(logits))
                probs = exp / np.sum(exp)
                prob = float(probs[1] if probs.size > 1 else probs[0])
            return round(min(1.0, max(0.0, prob)), 4), "onnx_cnn"
        except Exception:
            pass

    fallback_score = _deterministic_ela_heuristic(gray_residual, bounding_boxes)
    return fallback_score, "ela_heuristic_fallback"

