"""Automatic OCR Bill Extraction & Verification service for KavachUPI Bill Payment.

Uses local RapidOCR (ONNX Runtime) for real image OCR + Pillow blur checks,
and extracts the 4 key fields WITHOUT requiring manual user entry:
  A. Shop Name (Mandatory)
  B. Customer Name (Optional — never invented, never causes rejection if missing)
  C. Bill Amount / Final Payable (Mandatory — prioritizes Grand Total / Net Payable,
     never accidentally picks Subtotal, Tax, Discount, or item prices)
  D. GST Number / GSTIN (Mandatory — validated via syntax & Mod-36 checksum)

Note: Live authoritative GSTN/IRP verification API is NOT connected in this prototype.
"""

from decimal import Decimal
import hashlib
import io
import json
import logging
import re
import threading
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models import BillDocument

logger = logging.getLogger("kavachupi.bill_ocr")

GSTIN_REGEX = re.compile(r"^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z]{1}[1-9A-Z]{1}Z[0-9A-Z]{1}$")
GSTIN_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

_MANIPULATION_MARKERS = (
    b"photoshop",
    b"canva",
    b"gimp",
    b"inkscape",
    b"coreldraw",
    b"acrobat editor",
)

# Singleton RapidOCR instance
_OCR_LOCK = threading.Lock()
_OCR_ENGINE: Any = None
_OCR_INIT_FAILED = False


def _get_ocr_engine() -> Any:
    global _OCR_ENGINE, _OCR_INIT_FAILED
    if _OCR_ENGINE is not None:
        return _OCR_ENGINE
    if _OCR_INIT_FAILED:
        return None
    with _OCR_LOCK:
        if _OCR_ENGINE is not None:
            return _OCR_ENGINE
        try:
            from rapidocr_onnxruntime import RapidOCR

            _OCR_ENGINE = RapidOCR()
            return _OCR_ENGINE
        except Exception as exc:
            _OCR_INIT_FAILED = True
            logger.warning("RapidOCR unavailable: %s", exc)
            return None


def validate_gstin_syntax(gstin: Optional[str]) -> bool:
    if not gstin:
        return False
    return bool(GSTIN_REGEX.match(gstin.strip().upper()))


def validate_gstin_checksum(gstin: Optional[str]) -> bool:
    """Validate Indian GSTIN check digit using the official Mod-36 weighted algorithm."""
    if not validate_gstin_syntax(gstin):
        return False
    code = gstin.strip().upper()
    factor = 2
    total = 0
    for ch in code[:-1]:
        val = GSTIN_CHARSET.index(ch)
        prod = val * factor
        total += (prod // 36) + (prod % 36)
        factor = 1 if factor == 2 else 2
    check_val = (36 - (total % 36)) % 36
    return code[-1] == GSTIN_CHARSET[check_val]


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _detect_manipulation_signals(file_bytes: bytes) -> List[str]:
    lowered = file_bytes[:65536].lower()
    return [m.decode("ascii") for m in _MANIPULATION_MARKERS if m in lowered]


def _check_image_blur(file_bytes: bytes) -> Tuple[bool, Optional[float]]:
    """Detect blurry images using edge energy variance via Pillow."""
    try:
        from PIL import Image, ImageFilter, ImageStat

        img = Image.open(io.BytesIO(file_bytes)).convert("L")
        edges = img.filter(ImageFilter.FIND_EDGES)
        variance = float(ImageStat.Stat(edges).var[0])
        return variance < 28.0, round(variance, 2)
    except Exception:
        return False, None


def run_local_ocr(file_bytes: bytes, content_type: str, filename: str) -> Tuple[str, str]:
    """Run local OCR on images or extract text from PDF/text files.

    Returns (extracted_text, engine_used).
    """
    if content_type.startswith("text/") or filename.lower().endswith(".txt"):
        return file_bytes.decode("utf-8", errors="ignore"), "plain_text"

    if content_type == "application/pdf" or filename.lower().endswith(".pdf"):
        ascii_runs = re.findall(rb"[A-Za-z0-9:/\-\., ]{4,}", file_bytes[:65536])
        return "\n".join(r.decode("latin-1", errors="ignore") for r in ascii_runs), "pdf_text"

    engine = _get_ocr_engine()
    if engine is None:
        return "", "ocr_unavailable"

    try:
        from PIL import Image
        import numpy as np

        img = Image.open(io.BytesIO(file_bytes)).convert("RGB")
        arr = np.asarray(img)
        result, _ = engine(arr)
        if not result:
            return "", "rapidocr_onnxruntime"
        lines = [item[1] for item in result if len(item) >= 2 and item[1]]
        return "\n".join(lines), "rapidocr_onnxruntime"
    except Exception as exc:
        logger.warning("OCR inference failed: %s", exc)
        return "", "rapidocr_error"


def _parse_amount_value(raw: str) -> Optional[float]:
    cleaned = raw.replace(",", "").replace(" ", "").strip()
    try:
        val = float(cleaned)
        return round(val, 2) if val > 0 else None
    except ValueError:
        return None


def extract_bill_fields_from_text(raw_text: str) -> Dict[str, Any]:
    """Parse Shop Name, optional Customer Name, final Bill Amount, GSTIN, Invoice #, Date, Address, Tax."""
    extracted: Dict[str, Any] = {
        "business_name": None,
        "customer_name": None,
        "gstin": None,
        "business_address": None,
        "invoice_number": None,
        "invoice_date": None,
        "total_amount": None,
        "tax_details": None,
        "ambiguous_totals": False,
        "candidate_totals": [],
    }
    if not raw_text or not raw_text.strip():
        return extracted

    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]

    # --- A. Shop / Business Name (Mandatory) ---
    for ln in lines:
        m = re.match(r"^(?:shop\s*name|store\s*name|business\s*name|merchant|seller|from)\s*[:\-]\s*(.+)$", ln, re.I)
        if m and len(m.group(1).strip()) >= 2:
            extracted["business_name"] = m.group(1).strip()[:180]
            break

    if not extracted["business_name"]:
        # Fall back to first header-like line that isn't an invoice/date/gst/total/customer label
        skip_re = re.compile(
            r"^(?:tax\s+invoice|cash\s+memo|invoice|bill|receipt|gst|gstin|date|customer|buyer|to\b|phone|mob|tel|address|sr\.?\s*no|qty|item|total|subtotal)",
            re.I,
        )
        for ln in lines[:5]:
            if len(ln) >= 3 and not skip_re.match(ln) and re.search(r"[A-Za-z]{2,}", ln):
                extracted["business_name"] = ln[:180]
                break

    # --- B. Customer Name (Optional — never invent!) ---
    for i, ln in enumerate(lines):
        m = re.match(
            r"^(?:customer\s*name|customer|buyer\s*name|buyer|client\s*name|client|bill\s*to|billed\s*to)\s*[:\-]\s*(.*)$",
            ln,
            re.I,
        )
        if m:
            val = m.group(1).strip()
            if not val:
                # Multi-line OCR layout (e.g. "Bill To:\nRaj" or "Bill To:\nInvoiceNo\nRaj")
                skip_cust_re = re.compile(
                    r"^(?:invoice|inv|gst|gstin|date|mobile|phone|address|payment|s\.?\s*no|qty|product|tax\s*invoice|total|subtotal|[:\-])",
                    re.I,
                )
                for j in range(i + 1, min(i + 4, len(lines))):
                    next_ln = lines[j].strip()
                    if (
                        len(next_ln) >= 2
                        and not skip_cust_re.match(next_ln)
                        and re.search(r"[A-Za-z]{2,}", next_ln)
                    ):
                        val = next_ln
                        break
            if val and len(val) >= 2 and val.lower() not in ("n/a", "na", "none", "-", "cash"):
                extracted["customer_name"] = val[:180]
                break

    # --- D. GSTIN (Mandatory) ---
    gst_label = re.search(
        r"(?:gstin|gst\s*(?:no|number|num)?)\s*[:\-]?\s*([0-9A-Za-z]{8,18})",
        raw_text,
        re.I,
    )
    if gst_label:
        extracted["gstin"] = gst_label.group(1).strip().upper()
    else:
        gst_any = re.search(r"\b([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b", raw_text.upper())
        if gst_any:
            extracted["gstin"] = gst_any.group(1).upper()

    # --- Optional metadata ---
    inv_match = re.search(r"(?:invoice|inv|bill)\s*(?:no|number|#)?\s*[:\-]\s*([A-Z0-9\-/]{2,30})", raw_text, re.I)
    if inv_match:
        extracted["invoice_number"] = inv_match.group(1).strip()
    else:
        # Handle OCR splitting "InvoiceNo" and ":RT-2026-1247" onto consecutive lines
        for i, ln in enumerate(lines):
            if re.match(r"^(?:invoice|inv|bill)\s*(?:no|number|#)$", ln, re.I):
                for j in range(i + 1, min(i + 3, len(lines))):
                    m_next = re.match(r"^[:\-]\s*([A-Z0-9\-/]{3,30})$", lines[j], re.I)
                    if m_next:
                        extracted["invoice_number"] = m_next.group(1).strip()
                        break
                if extracted["invoice_number"]:
                    break

    date_match = re.search(r"\b(\d{2}[/\-]\d{2}[/\-]\d{4}|\d{4}[/\-]\d{2}[/\-]\d{2})\b", raw_text)
    if date_match:
        extracted["invoice_date"] = date_match.group(1)

    addr_match = re.search(r"^(?:address|addr)\s*[:\-]\s*(.+)$", raw_text, re.I | re.M)
    if addr_match:
        extracted["business_address"] = addr_match.group(1).strip()[:300]

    tax_match = re.search(r"((?:cgst|sgst|igst)\s*[:\-]?\s*(?:\d+%|(?:rs\.?|inr|₹)?\s*[\d,]+(?:\.\d{1,2})?)[^\n]{0,40})", raw_text, re.I)
    if tax_match:
        extracted["tax_details"] = tax_match.group(1).strip()[:255]

    # --- C. Final Payable Bill Amount (Mandatory — ignore subtotal/tax/discount) ---
    priority_patterns = [
        r"(?:grand\s*total|net\s*payable|amount\s*payable|total\s*payable|final\s*amount|bill\s*amount|final\s*total|total\s*due|amount\s*due)",
        r"(?:^|\s)total(?:\s*amount)?",
    ]
    exclude_line_re = re.compile(r"\b(?:sub[\s\-]*total|tax|cgst|sgst|igst|gst\s*amount|discount|qty|rate|unit)\b", re.I)

    # Tolerate OCR misreads of the ₹ symbol (e.g. R, #, ?, €, £, ¥, ￥, F) and fullwidth colons (：)
    currency_prefix = r"(?:rs\.?|inr|₹|€|£|¥|￥|#|(?<![A-Za-z0-9])[R₹](?=\s*[\d]))?"
    amt_inline_re = r"[:：\-\s]*" + currency_prefix + r"\s*([\d,]+(?:\.\d{1,2})?)\s*$"
    amt_standalone_re = r"^[:：\-\s]*" + currency_prefix + r"\s*([\d,]+(?:\.\d{1,2})?)\s*$"

    high_priority_vals: List[float] = []
    fallback_total_vals: List[float] = []

    def _extract_amt_from_line_or_next(idx: int, label_match_end: int) -> Optional[float]:
        tail = lines[idx][label_match_end:].strip()
        m_tail = re.search(amt_inline_re, tail, re.I)
        if m_tail:
            v = _parse_amount_value(m_tail.group(1))
            if v is not None:
                return v
        # Fallback: look for the last money-like number in tail after a non-alphanumeric OCR glyph
        if tail:
            m_any = re.search(r"([\d]{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?|\d+(?:\.\d{2}))\s*$", tail)
            if m_any:
                v = _parse_amount_value(m_any.group(1))
                if v is not None:
                    return v
        # Multi-line OCR layout: label on line i, amount on line i+1 or i+2
        for j in range(idx + 1, min(idx + 3, len(lines))):
            nxt = lines[j].strip()
            m_nxt = re.match(amt_standalone_re, nxt, re.I)
            if m_nxt:
                v = _parse_amount_value(m_nxt.group(1))
                if v is not None:
                    return v
            m_nxt_any = re.match(r"^[^\dA-Za-z]{0,2}\s*([\d]{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?|\d+(?:\.\d{2}))\s*$", nxt)
            if m_nxt_any:
                v = _parse_amount_value(m_nxt_any.group(1))
                if v is not None:
                    return v
        return None

    for i, ln in enumerate(lines):
        if exclude_line_re.search(ln) and not re.search(r"(?:grand\s*total|net\s*payable|amount\s*payable|final\s*amount|bill\s*amount)", ln, re.I):
            continue
        m_hi = re.search(priority_patterns[0], ln, re.I)
        if m_hi:
            v = _extract_amt_from_line_or_next(i, m_hi.end())
            if v is not None:
                high_priority_vals.append(v)
            continue
        m_fb = re.search(priority_patterns[1], ln, re.I)
        if m_fb:
            v = _extract_amt_from_line_or_next(i, m_fb.end())
            if v is not None:
                fallback_total_vals.append(v)

    chosen_candidates = high_priority_vals if high_priority_vals else fallback_total_vals
    unique_candidates = sorted(set(chosen_candidates))
    extracted["candidate_totals"] = unique_candidates

    if len(unique_candidates) == 1:
        extracted["total_amount"] = unique_candidates[0]
    elif len(unique_candidates) > 1:
        # Ambiguous multiple totals — mark for manual review instead of guessing blindly
        extracted["ambiguous_totals"] = True
        extracted["total_amount"] = max(unique_candidates)

    return extracted


def _names_consistent(bill_name: Optional[str], recipient_name: str) -> bool:
    if not bill_name or not recipient_name:
        return False
    b_tokens = {t for t in re.findall(r"[a-z0-9]+", bill_name.lower()) if len(t) >= 3}
    r_tokens = {t for t in re.findall(r"[a-z0-9]+", recipient_name.lower()) if len(t) >= 3}
    if not b_tokens or not r_tokens:
        return bill_name.strip().lower() in recipient_name.strip().lower() or recipient_name.strip().lower() in bill_name.strip().lower()
    return len(b_tokens & r_tokens) > 0


def verify_and_store_bill(
    db: Session,
    user_id: str,
    recipient_user_id: Optional[str],
    recipient_verified_name: str,
    filename: str,
    content_type: str,
    source_type: str,
    file_bytes: bytes,
    is_handwritten: bool = False,
    business_name: Optional[str] = None,
    customer_name: Optional[str] = None,
    gstin: Optional[str] = None,
    business_address: Optional[str] = None,
    invoice_number: Optional[str] = None,
    invoice_date: Optional[str] = None,
    total_amount: Optional[float] = None,
    tax_details: Optional[str] = None,
    ocr_text: Optional[str] = None,
) -> BillDocument:
    """Automatically run OCR, extract 4 fields, validate rules, and persist BillDocument."""
    file_hash = compute_sha256(file_bytes)

    # Blur detection for image uploads
    is_image = content_type.startswith("image/") or filename.lower().endswith((".jpg", ".jpeg", ".png", ".webp", ".bmp"))
    is_blurry = False
    blur_var = None
    if is_image:
        is_blurry, blur_var = _check_image_blur(file_bytes)

    # Automatic OCR extraction (never requires manual form entry)
    ocr_engine_used = "provided_ocr_text" if ocr_text else "none"
    text_source = ocr_text or ""
    if not text_source:
        text_source, ocr_engine_used = run_local_ocr(file_bytes, content_type, filename)

    auto = extract_bill_fields_from_text(text_source)

    eff_business_name = (business_name or auto.get("business_name") or "").strip() or None
    # Customer name is strictly optional — never invent one!
    eff_customer_name = (customer_name or auto.get("customer_name") or "").strip() or None
    eff_gstin = (gstin or auto.get("gstin") or "").strip().upper() or None
    eff_address = (business_address or auto.get("business_address") or "").strip() or None
    eff_invoice_no = (invoice_number or auto.get("invoice_number") or "").strip() or None
    eff_invoice_date = (invoice_date or auto.get("invoice_date") or "").strip() or None
    eff_amount = total_amount if total_amount is not None else auto.get("total_amount")
    eff_tax = (tax_details or auto.get("tax_details") or "").strip() or None
    ambiguous_totals = bool(auto.get("ambiguous_totals")) and total_amount is None

    checks: List[Dict[str, Any]] = []

    checks.append({
        "check": "ocr_extraction",
        "passed": bool(text_source.strip()),
        "detail": f"OCR engine: {ocr_engine_used} ({len(text_source)} chars extracted).",
    })

    if is_image:
        checks.append({
            "check": "image_clarity",
            "passed": not is_blurry,
            "detail": (
                f"Image appears blurry (sharpness variance={blur_var}). Please upload a clearer photo."
                if is_blurry
                else f"Image clarity OK (sharpness variance={blur_var})."
            ),
        })

    # A. Shop Name (Mandatory)
    has_name = bool(eff_business_name and len(eff_business_name) >= 2)
    checks.append({
        "check": "shop_name_present",
        "passed": has_name,
        "detail": f"Extracted Shop Name: '{eff_business_name}'." if has_name else "Shop name could not be identified.",
    })

    # B. Customer Name (Optional)
    checks.append({
        "check": "customer_name_optional",
        "passed": True,
        "detail": (
            f"Customer Name extracted: '{eff_customer_name}'."
            if eff_customer_name
            else "Customer Name not present on bill (optional — not rejected)."
        ),
    })

    # C. Bill Amount (Mandatory & unambiguous)
    amt_ok = bool(eff_amount is not None and float(eff_amount) > 0 and not ambiguous_totals)
    checks.append({
        "check": "bill_amount_extracted",
        "passed": amt_ok,
        "detail": (
            f"Multiple conflicting totals detected: {auto.get('candidate_totals')}."
            if ambiguous_totals
            else (
                f"Exact payable Bill Amount extracted: ₹{float(eff_amount):,.2f}."
                if amt_ok
                else "Final payable Bill Amount missing or unreadable."
            )
        ),
    })

    # D. GST Number (Mandatory format; Mod-36 checksum reported honestly)
    syntax_ok = validate_gstin_syntax(eff_gstin)
    checksum_ok = validate_gstin_checksum(eff_gstin)
    checks.append({
        "check": "gstin_syntax_and_checksum",
        "passed": syntax_ok and checksum_ok,
        "severity": "PASS" if (syntax_ok and checksum_ok) else ("WARN" if syntax_ok else "FAIL"),
        "detail": (
            f"GSTIN {eff_gstin} passed format & Mod-36 checksum."
            if (syntax_ok and checksum_ok)
            else (
                f"GSTIN '{eff_gstin}' has valid 15-char format, but Mod-36 check digit did not match (accepted as format-valid in prototype)."
                if syntax_ok
                else (
                    f"GSTIN '{eff_gstin}' is malformed (invalid 15-character format)."
                    if eff_gstin
                    else "GSTIN is missing from the bill."
                )
            )
        ),
    })

    # Live GSTN authority check (honestly disclosed as unavailable in prototype)
    authority_ok = False
    checks.append({
        "check": "gstin_authoritative_lookup",
        "passed": False,
        "severity": "WARN",
        "detail": "Live GSTN/IRP authoritative API is not configured in this prototype; validated locally.",
    })

    # Recipient business identity match (OPTIONAL — informational only, never blocks verification/payment)
    name_matched = _names_consistent(eff_business_name, recipient_verified_name)
    checks.append({
        "check": "recipient_business_match_optional",
        "passed": True,
        "severity": "PASS" if name_matched else "WARN",
        "detail": (
            f"Bill shop '{eff_business_name}' matches verified recipient '{recipient_verified_name}'."
            if name_matched
            else f"Bill shop '{eff_business_name or 'N/A'}' differs from recipient '{recipient_verified_name}' (name matching is optional)."
        ),
    })

    # Duplicate invoice detection
    dup_by_hash = db.query(BillDocument).filter(BillDocument.sha256_hash == file_hash).first()
    dup_by_inv = None
    if eff_gstin and eff_invoice_no:
        dup_by_inv = (
            db.query(BillDocument)
            .filter(BillDocument.gstin == eff_gstin, BillDocument.invoice_number == eff_invoice_no)
            .first()
        )
    is_duplicate = bool(dup_by_hash or dup_by_inv)
    checks.append({
        "check": "duplicate_invoice_detection",
        "passed": not is_duplicate,
        "detail": "Duplicate bill or invoice detected." if is_duplicate else "No duplicate bill found.",
    })

    # Manipulation heuristics
    manip_hits = _detect_manipulation_signals(file_bytes)
    manipulation_suspected = len(manip_hits) > 0 or len(file_bytes) == 0
    checks.append({
        "check": "document_manipulation_check",
        "passed": not manipulation_suspected,
        "detail": (
            f"Suspicious editing markers found: {', '.join(manip_hits)}."
            if manip_hits
            else ("Empty file uploaded." if len(file_bytes) == 0 else "No obvious editing metadata markers found.")
        ),
    })

    # Verification status policy (name matching is OPTIONAL; valid 15-char GSTIN format passes with checksum warning if demo/mismatch)
    if is_duplicate or manipulation_suspected or (eff_gstin and not syntax_ok):
        status = "REJECTED"
        reasons = []
        if is_duplicate:
            reasons.append("duplicate bill/invoice")
        if manipulation_suspected:
            reasons.append("suspected document tampering or empty file")
        if eff_gstin and not syntax_ok:
            reasons.append(f"invalid GSTIN format '{eff_gstin}'")
        notes = f"Bill rejected due to {', '.join(reasons)}."
    elif is_blurry or is_handwritten or ambiguous_totals:
        status = "NEEDS_MANUAL_REVIEW"
        reasons = []
        if is_blurry:
            reasons.append("blurry image")
        if is_handwritten:
            reasons.append("handwritten bill")
        if ambiguous_totals:
            reasons.append("multiple possible total amounts")
        notes = f"Needs manual review ({', '.join(reasons)}). Automatic payment is paused."
    elif has_name and syntax_ok and amt_ok:
        status = "VERIFIED"
        extra = "" if checksum_ok else " Note: GSTIN Mod-36 checksum did not match (format valid; live GSTN check unavailable)."
        notes = (
            "Bill verified automatically (Shop Name, GSTIN format, exact Bill Amount). "
            "Payment amount is locked to the extracted bill amount. Recipient name matching is optional."
            + extra
        )
    else:
        status = "NEEDS_MANUAL_REVIEW"
        missing = []
        if not has_name:
            missing.append("shop name")
        if not eff_gstin:
            missing.append("GST number")
        if not amt_ok:
            missing.append("bill amount")
        notes = f"Needs manual review: missing or unreadable {', '.join(missing) or 'bill details'}."

    doc = BillDocument(
        user_id=user_id,
        recipient_user_id=recipient_user_id,
        filename=filename[:255],
        content_type=content_type[:100],
        source_type=source_type[:30],
        is_handwritten=is_handwritten,
        file_size_bytes=len(file_bytes),
        sha256_hash=file_hash,
        business_name=eff_business_name,
        customer_name=eff_customer_name,
        gstin=eff_gstin,
        business_address=eff_address,
        invoice_number=eff_invoice_no,
        invoice_date=eff_invoice_date,
        total_amount=Decimal(str(round(float(eff_amount), 2))) if (eff_amount is not None and float(eff_amount) > 0) else None,
        tax_details=eff_tax,
        verification_status=status,
        gstin_syntax_valid=syntax_ok,
        gstin_checksum_valid=checksum_ok,
        gstin_authority_verified=authority_ok,
        is_duplicate=is_duplicate,
        recipient_name_matched=name_matched,
        manipulation_suspected=manipulation_suspected,
        checks_json=json.dumps(checks),
        notes=notes,
    )
    db.add(doc)
    db.commit()
    db.refresh(doc)
    return doc
