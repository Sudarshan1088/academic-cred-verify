from __future__ import annotations

import base64
import io
import sys
from pathlib import Path

import cv2
import numpy as np
import pikepdf
import pymupdf
from PIL import Image

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.forensics.pipeline import run_forensics_pipeline


def _build_clean_transcript_pdf() -> bytes:
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    page.insert_text((72, 90), "SKN SINHGAD INSTITUTE OF TECHNOLOGY AND SCIENCE", fontsize=15)
    page.insert_text((72, 130), "OFFICIAL ACADEMIC TRANSCRIPT", fontsize=12)
    page.insert_text((72, 180), "Student Name: Aarav Kulkarni", fontsize=11)
    page.insert_text((72, 205), "PRN: 72219042K", fontsize=11)
    page.insert_text((72, 230), "Program: B.E. Computer Engineering", fontsize=11)
    page.insert_text((72, 255), "CGPA: 9.38 / 10.00", fontsize=11)
    page.insert_text((72, 280), "Graduation Year: 2026", fontsize=11)
    doc.set_metadata(
        {
            "title": "Academic Transcript",
            "producer": "SKN SITS ERP Transcript Engine",
            "creator": "SKN SITS Examination Cell",
            "creationDate": "D:20260601100000+05'30'",
            "modDate": "D:20260601100000+05'30'",
        }
    )
    buf = doc.tobytes()
    doc.close()
    return buf


def _build_tampered_transcript_pdf(clean_bytes: bytes) -> bytes:
    # Render clean page and splice a high-contrast JPEG-compressed forged CGPA patch
    doc = pymupdf.open(stream=clean_bytes, filetype="pdf")
    page = doc[0]
    pix = page.get_pixmap(dpi=200, alpha=False)
    img = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, 3).copy()

    # Create a forged patch with slight scanner/copy noise saved at low JPEG quality (Q=25)
    # to induce strong ELA compression discrepancy relative to the rest of the page
    rng = np.random.default_rng(42)
    patch = np.full((140, 460, 3), 240, dtype=np.uint8)
    noise = rng.integers(-12, 13, size=patch.shape, dtype=np.int16)
    patch = np.clip(patch.astype(np.int16) + noise, 0, 255).astype(np.uint8)
    cv2.putText(patch, "CGPA: 9.95 / 10.00", (18, 82), cv2.FONT_HERSHEY_SIMPLEX, 1.15, (15, 15, 15), 3)
    patch_buf = io.BytesIO()
    Image.fromarray(patch).save(patch_buf, format="JPEG", quality=25)
    patch_buf.seek(0)
    forged_patch = np.array(Image.open(patch_buf).convert("RGB"))

    img[650:790, 170:630] = forged_patch
    doc.close()

    # Save tampered image into PDF and inject forged metadata + incremental update
    tampered_doc = pymupdf.open()
    p = tampered_doc.new_page(width=595, height=842)
    out_buf = io.BytesIO()
    Image.fromarray(img).save(out_buf, format="JPEG", quality=98)
    p.insert_image(pymupdf.Rect(0, 0, 595, 842), stream=out_buf.getvalue())
    base_bytes = tampered_doc.tobytes()
    tampered_doc.close()

    with pikepdf.open(io.BytesIO(base_bytes)) as pdf:
        pdf.docinfo["/Producer"] = "Adobe Photoshop CC 24.0 / Canva"
        pdf.docinfo["/Creator"] = "Canva Design Studio"
        pdf.docinfo["/CreationDate"] = "D:20260601100000+05'30'"
        pdf.docinfo["/ModDate"] = "D:20260615183000+05'30'"
        out_pdf = io.BytesIO()
        pdf.save(out_pdf)
        raw = out_pdf.getvalue()

    # Append a trailing incremental comment + extra %%EOF marker simulating incremental rewrite
    return raw + b"\n% incremental edit\n%%EOF\n"


def test_forensics_clean_vs_tampered_pdf():
    clean_pdf = _build_clean_transcript_pdf()
    tampered_pdf = _build_tampered_transcript_pdf(clean_pdf)

    clean_res = run_forensics_pipeline(clean_pdf)
    tampered_res = run_forensics_pipeline(tampered_pdf)

    assert clean_res["verdict"] == "LOW_RISK"
    assert clean_res["is_authentic"] is True
    assert clean_res["tamper_probability"] < 0.30
    assert clean_res["inference_mode"] in ("ela_heuristic_fallback", "onnx_cnn")

    # Verify heatmap is valid base64 PNG
    decoded_heatmap = base64.b64decode(tampered_res["heatmap_b64"])
    assert decoded_heatmap.startswith(b"\x89PNG")

    assert tampered_res["tamper_probability"] > clean_res["tamper_probability"]
    assert tampered_res["tamper_probability"] >= 0.65
    assert tampered_res["is_authentic"] is False
    assert tampered_res["verdict"] in ("MANUAL_REVIEW", "HIGH_TAMPER_PROBABILITY")
    assert any("SUSPICIOUS_EDITOR_SOFTWARE" in f for f in tampered_res["metadata_flags"])
    assert any("TIMESTAMP_MISMATCH" in f for f in tampered_res["metadata_flags"])
    assert tampered_res["eof_markers"] >= 2
    assert len(tampered_res["bounding_boxes"]) >= 1

