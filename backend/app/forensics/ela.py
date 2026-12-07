from __future__ import annotations

import base64
import io
from typing import Any, Dict, List

import cv2
import numpy as np
import pymupdf  # PyMuPDF fallback when poppler is unavailable
from pdf2image import convert_from_bytes
from PIL import Image


def render_pdf_first_page_in_memory(pdf_bytes: bytes, dpi: int = 200) -> np.ndarray:
    """
    Render page 1 of a PDF to BGR numpy array strictly in RAM.
    Uses pdf2image (poppler) when available, with PyMuPDF in-memory fallback.
    """
    try:
        pil_pages = convert_from_bytes(pdf_bytes, dpi=dpi, first_page=1, last_page=1, fmt="png")
        if pil_pages:
            rgb = np.array(pil_pages[0].convert("RGB"))
            return cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    except Exception:
        pass

    doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    try:
        if len(doc) == 0:
            raise ValueError("PDF contains zero pages")
        page = doc[0]
        zoom = dpi / 72.0
        pix = page.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom), alpha=False)
        rgb = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3)
        return cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    finally:
        doc.close()


def _encode_png_b64(bgr_img: np.ndarray, max_width: int = 960) -> str:
    h, w = bgr_img.shape[:2]
    if w > max_width:
        scale = max_width / float(w)
        bgr_img = cv2.resize(bgr_img, (max_width, int(h * scale)), interpolation=cv2.INTER_AREA)
    ok, buf = cv2.imencode(".png", bgr_img)
    if not ok:
        return ""
    return base64.b64encode(buf.tobytes()).decode("ascii")


def compute_ela_analysis(pdf_bytes: bytes, jpeg_quality: int = 90, residual_scale: float = 15.0) -> Dict[str, Any]:
    """
    Stage 2: Error Level Analysis (ELA) in memory.
    Re-encodes the rendered page at JPEG quality 90 in BytesIO, computes scaled absdiff,
    extracts localized high-variance contour bounding boxes, and renders a heatmap overlay.
    """
    orig_bgr = render_pdf_first_page_in_memory(pdf_bytes, dpi=200)
    orig_rgb = cv2.cvtColor(orig_bgr, cv2.COLOR_BGR2RGB)
    pil_img = Image.fromarray(orig_rgb)

    jpeg_buf = io.BytesIO()
    pil_img.save(jpeg_buf, format="JPEG", quality=jpeg_quality)
    jpeg_buf.seek(0)
    resaved_pil = Image.open(jpeg_buf).convert("RGB")
    resaved_bgr = cv2.cvtColor(np.array(resaved_pil), cv2.COLOR_RGB2BGR)
    jpeg_buf.close()

    raw_diff = cv2.absdiff(orig_bgr, resaved_bgr)
    scaled_residual = np.clip(raw_diff.astype(np.float32) * residual_scale, 0, 255).astype(np.uint8)
    gray_res = cv2.cvtColor(scaled_residual, cv2.COLOR_BGR2GRAY)

    # Adaptive / statistical anomaly thresholding for localized high-variance tamper regions
    mean_val = float(np.mean(gray_res))
    std_val = float(np.std(gray_res))
    thresh_val = max(65.0, min(220.0, mean_val + 3.5 * std_val))
    _, mask = cv2.threshold(gray_res, thresh_val, 255, cv2.THRESH_BINARY)

    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (11, 11))
    closed = cv2.morphologyEx(mask, cv2.MORPH_CLOSE, kernel)
    contours, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

    img_h, img_w = gray_res.shape
    total_area = float(img_h * img_w)
    bounding_boxes: List[Dict[str, Any]] = []

    for cnt in contours:
        x, y, w, h = cv2.boundingRect(cnt)
        area = w * h
        if area < 300 or area > 0.65 * total_area:
            continue
        roi = gray_res[y : y + h, x : x + w]
        roi_mean = float(np.mean(roi))
        if roi_mean < 32.0:
            continue
        bounding_boxes.append(
            {
                "x": int(x),
                "y": int(y),
                "w": int(w),
                "h": int(h),
                "area": int(area),
                "mean_residual": round(roi_mean, 2),
            }
        )

    bounding_boxes.sort(key=lambda b: b["mean_residual"] * b["area"], reverse=True)
    bounding_boxes = bounding_boxes[:12]

    # Build annotated heatmap overlay
    heatmap_color = cv2.applyColorMap(gray_res, cv2.COLORMAP_JET)
    overlay = cv2.addWeighted(orig_bgr, 0.55, heatmap_color, 0.45, 0)
    for box in bounding_boxes:
        cv2.rectangle(
            overlay,
            (box["x"], box["y"]),
            (box["x"] + box["w"], box["y"] + box["h"]),
            (0, 0, 255),
            3,
        )

    return {
        "residual_bgr": scaled_residual,
        "gray_residual": gray_res,
        "bounding_boxes": bounding_boxes,
        "original_preview_b64": _encode_png_b64(orig_bgr),
        "heatmap_b64": _encode_png_b64(overlay),
    }

