from __future__ import annotations

import io
import re
from datetime import datetime
from typing import Any, Dict, List, Set

import pikepdf
from pypdf import PdfReader

SUSPICIOUS_EDITORS = (
    "photoshop",
    "canva",
    "gimp",
    "illustrator",
    "sejda",
    "ilovepdf",
    "inkscape",
    "coreldraw",
    "affinity",
    "figma",
    "foxit",
    "smallpdf",
    "pdfescape",
)


def _parse_pdf_date(raw: str | None) -> datetime | None:
    if not raw:
        return None
    match = re.search(r"D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})", str(raw))
    if not match:
        return None
    try:
        vals = [int(g) for g in match.groups()]
        return datetime(vals[0], vals[1], vals[2], vals[3], vals[4], vals[5])
    except ValueError:
        return None


def analyze_pdf_structure(pdf_bytes: bytes) -> Dict[str, Any]:
    """
    Stage 1: Stateless in-memory PDF structural & metadata forensics using pikepdf + pypdf.
    Zero temporary files written to disk.
    """
    flags: List[str] = []
    risk = 0.0

    eof_count = pdf_bytes.count(b"%%EOF")
    if eof_count > 1:
        flags.append(f"INCREMENTAL_UPDATES_DETECTED ({eof_count} %%EOF markers)")
        risk += min(0.35, 0.18 * (eof_count - 1))

    metadata: Dict[str, Any] = {}
    font_names: Set[str] = set()
    annotation_count = 0
    image_xobject_count = 0
    page_count = 0

    try:
        with pikepdf.open(io.BytesIO(pdf_bytes)) as pdf:
            page_count = len(pdf.pages)
            docinfo = pdf.docinfo
            for key in ("/Producer", "/Creator", "/CreationDate", "/ModDate", "/Title", "/Author"):
                if key in docinfo:
                    metadata[key.lstrip("/")] = str(docinfo[key])

            with pdf.open_metadata() as xmp:
                for xmp_key in ("xmp:CreatorTool", "pdf:Producer", "xmp:CreateDate", "xmp:ModifyDate"):
                    if xmp_key in xmp:
                        metadata[xmp_key] = str(xmp[xmp_key])

            for page in pdf.pages:
                annots = page.get("/Annots")
                if annots:
                    annotation_count += len(annots)
                resources = page.get("/Resources")
                if resources:
                    fonts = resources.get("/Font")
                    if fonts:
                        for fk in fonts.keys():
                            font_obj = fonts[fk]
                            base_font = font_obj.get("/BaseFont")
                            if base_font:
                                font_names.add(str(base_font))
                    xobjs = resources.get("/XObject")
                    if xobjs:
                        for xk in xobjs.keys():
                            xo = xobjs[xk]
                            if xo.get("/Subtype") == "/Image":
                                image_xobject_count += 1
    except Exception as exc:
        flags.append(f"PIKEPDF_PARSE_WARNING ({type(exc).__name__})")
        risk += 0.25

    # Cross-check with pypdf for resilient metadata extraction
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        if reader.metadata:
            for k, v in reader.metadata.items():
                clean_k = str(k).lstrip("/")
                if clean_k not in metadata and v is not None:
                    metadata[clean_k] = str(v)
        if page_count == 0:
            page_count = len(reader.pages)
    except Exception:
        pass

    # Check suspicious image/design editing software
    software_fields = " ".join(
        str(metadata.get(k, "")) for k in ("Producer", "Creator", "pdf:Producer", "xmp:CreatorTool")
    ).lower()
    matched_editors = [ed for ed in SUSPICIOUS_EDITORS if ed in software_fields]
    if matched_editors:
        flags.append(f"SUSPICIOUS_EDITOR_SOFTWARE ({', '.join(matched_editors)})")
        risk += 0.45

    # Check CreationDate vs ModDate divergence
    c_dt = _parse_pdf_date(metadata.get("CreationDate"))
    m_dt = _parse_pdf_date(metadata.get("ModDate"))
    if c_dt and m_dt and (m_dt - c_dt).total_seconds() > 60:
        flags.append(f"TIMESTAMP_MISMATCH (ModDate {m_dt.isoformat()} > CreationDate {c_dt.isoformat()})")
        risk += 0.30

    # Check overlay annotations (often used to mask text)
    if annotation_count > 0:
        flags.append(f"OVERLAY_ANNOTATIONS_PRESENT ({annotation_count} annotations)")
        risk += min(0.25, 0.10 * annotation_count)

    # Check mixed/excessive font subsets (e.g. forged text using a different font subset)
    if len(font_names) >= 6:
        flags.append(f"INCONSISTENT_FONT_SUBSETS ({len(font_names)} distinct fonts)")
        risk += 0.15

    # Mixed embedded image patches in a single-page transcript
    if page_count == 1 and image_xobject_count >= 2:
        flags.append(f"MULTIPLE_IMAGE_XOBJECTS ({image_xobject_count} images on page 1)")
        risk += 0.15

    structural_risk = round(min(1.0, max(0.0, risk)), 4)
    return {
        "structural_risk": structural_risk,
        "metadata_flags": flags,
        "pdf_metadata": metadata,
        "eof_markers": eof_count,
        "font_count": len(font_names),
        "annotation_count": annotation_count,
        "image_xobject_count": image_xobject_count,
    }

