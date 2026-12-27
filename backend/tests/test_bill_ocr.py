"""Automated tests for Automatic OCR Bill Extraction & Locked Payment Amount (12 scenarios)."""

import io
import os
import sys
import uuid

from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFilter, ImageFont
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.gateway.bill_verifier import GSTIN_CHARSET, extract_bill_fields_from_text, validate_gstin_checksum
from app.main import app


def _make_valid_gstin(prefix14: str = "33ABCDE1234F1Z") -> str:
    """Compute the real Mod-36 check digit for a 14-char GSTIN prefix."""
    factor = 2
    total = 0
    for ch in prefix14:
        val = GSTIN_CHARSET.index(ch)
        prod = val * factor
        total += (prod // 36) + (prod % 36)
        factor = 1 if factor == 2 else 2
    check_val = (36 - (total % 36)) % 36
    return prefix14 + GSTIN_CHARSET[check_val]


VALID_GSTIN = _make_valid_gstin("33ABCDE1234F1Z")


def _render_bill_image(lines: list[str], blur_radius: float = 0.0) -> bytes:
    """Render a clean synthetic invoice image (PNG) for real RapidOCR extraction."""
    width, height = 900, 60 + 46 * len(lines)
    img = Image.new("RGB", (width, height), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("arial.ttf", 28)
    except Exception:
        font = ImageFont.load_default()
    y = 30
    for line in lines:
        draw.text((40, y), line, fill=(0, 0, 0), font=font)
        y += 46
    if blur_radius > 0:
        img = img.filter(ImageFilter.GaussianBlur(radius=blur_radius))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _register_and_login(client: TestClient, full_name: str, phone: str, upi_id: str, balance: float = 50000.0):
    email = f"{uuid.uuid4().hex[:8]}@example.com"
    r = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": full_name,
            "email": email,
            "phone": phone,
            "password": "StrongPassword!123",
            "upi_id": upi_id,
        },
    )
    assert r.status_code == 201, r.text
    token = r.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    # Set Demo PIN
    r_pin = client.post("/api/v1/security/demo-pin", json={"pin": "2468"}, headers=headers)
    assert r_pin.status_code in (200, 201), r_pin.text
    # Ensure sufficient balance for test via direct DB helper if needed
    from app.database import SessionLocal
    from app.models import MockUpiAccount, User

    db = SessionLocal()
    try:
        u = db.query(User).filter(User.email == email).first()
        acc = db.query(MockUpiAccount).filter(MockUpiAccount.user_id == u.id).first()
        acc.balance = balance
        db.commit()
    finally:
        db.close()
    return headers, email


def _unique_phone() -> str:
    return "9" + str(uuid.uuid4().int)[:9]


def test_01_to_06_parser_and_gstin_unit_scenarios():
    # Scenario 1: Shop name, customer name, valid GSTIN, Rs 20,000 Grand Total (ignore subtotal/tax/discount)
    text_full = (
        "SHOP NAME: ABC Electronics\n"
        "CUSTOMER NAME: Raj\n"
        f"GSTIN: {VALID_GSTIN}\n"
        "Invoice No: INV-2026-101\n"
        "Date: 27/12/2026\n"
        "Subtotal: 17000.00\n"
        "GST 18%: 3060.00\n"
        "Discount: 60.00\n"
        "Grand Total: Rs. 20,000.00\n"
    )
    f1 = extract_bill_fields_from_text(text_full)
    assert f1["business_name"] and "ABC Electronics" in f1["business_name"]
    assert f1["customer_name"] == "Raj"
    assert f1["gstin"] == VALID_GSTIN
    assert validate_gstin_checksum(f1["gstin"]) is True
    assert f1["total_amount"] == 20000.0

    # Scenario 2: Missing customer name must stay None (never invented)
    text_no_cust = (
        "SHOP NAME: ABC Electronics\n"
        f"GST Number: {VALID_GSTIN}\n"
        "Net Payable: 20000.00\n"
    )
    f2 = extract_bill_fields_from_text(text_no_cust)
    assert f2["customer_name"] is None
    assert f2["total_amount"] == 20000.0

    # Scenario 3: Handwritten customer name label variant
    text_hw_cust = (
        "ABC Electronics\n"
        "Customer: Priya Sharma\n"
        f"GSTIN: {VALID_GSTIN}\n"
        "Total Payable: 12500\n"
    )
    f3 = extract_bill_fields_from_text(text_hw_cust)
    assert f3["customer_name"] == "Priya Sharma"
    assert f3["total_amount"] == 12500.0


def test_bill_ocr_end_to_end_12_scenarios():
    from app.main import _ensure_new_columns

    _ensure_new_columns()
    client = TestClient(app)

    sender_phone = _unique_phone()
    shop_phone = _unique_phone()
    unrelated_phone = _unique_phone()

    sender_hdrs, _ = _register_and_login(
        client, "Test Buyer", sender_phone, f"buyer{uuid.uuid4().hex[:6]}@kavach", balance=50000.0
    )
    shop_hdrs, _ = _register_and_login(
        client, "ABC Electronics", shop_phone, f"abc{uuid.uuid4().hex[:6]}@kavach", balance=10000.0
    )
    _register_and_login(
        client, "Random Person", unrelated_phone, f"rnd{uuid.uuid4().hex[:6]}@kavach", balance=5000.0
    )

    # Set sender limits so ₹20,000 is easy to test (known_contact_limit = 25000, max_single = 50000)
    r_lim = client.put(
        "/api/v1/security/limits",
        json={
            "daytime_limit": 25000,
            "nighttime_limit": 25000,
            "max_single_transaction": 50000,
            "known_contact_limit": 25000,
            "unknown_contact_limit": 25000,
            "daily_limit": 100000,
        },
        headers=sender_hdrs,
    )
    assert r_lim.status_code == 200, r_lim.text

    # Scenario 1: Real PNG image OCR — Shop + Customer + GSTIN + ₹20,000
    inv1_no = f"INV-{uuid.uuid4().hex[:6].upper()}"
    bill1_bytes = _render_bill_image(
        [
            "SHOP NAME: ABC Electronics",
            "CUSTOMER NAME: Raj",
            f"GSTIN: {VALID_GSTIN}",
            f"Invoice No: {inv1_no}",
            "Subtotal: 17000.00",
            "CGST 9%: 1500.00",
            "SGST 9%: 1500.00",
            "Grand Total: Rs 20,000.00",
        ]
    )
    r1 = client.post(
        "/api/v1/gateway/bills/verify",
        files={"file": ("bill1.png", bill1_bytes, "image/png")},
        data={"recipient_phone": shop_phone, "source_type": "gallery", "is_handwritten": "false"},
        headers=sender_hdrs,
    )
    assert r1.status_code == 201, r1.text
    b1 = r1.json()
    assert b1["business_name"] and "ABC" in b1["business_name"].upper()
    assert b1["customer_name"] and "RAJ" in b1["customer_name"].upper()
    assert b1["gstin"] == VALID_GSTIN
    assert b1["total_amount"] == 20000.0
    assert b1["verification_status"] == "VERIFIED", b1["checks"]

    # Scenario 2: Bill WITHOUT customer name (must still be VERIFIED and customer_name empty)
    inv2_no = f"INV-{uuid.uuid4().hex[:6].upper()}"
    bill2_txt = (
        "SHOP NAME: ABC Electronics\n"
        f"GSTIN: {VALID_GSTIN}\n"
        f"Invoice No: {inv2_no}\n"
        "Grand Total: Rs. 8,500.00\n"
    ).encode("utf-8")
    r2 = client.post(
        "/api/v1/gateway/bills/verify",
        files={"file": ("bill2.txt", bill2_txt, "text/plain")},
        data={"recipient_phone": shop_phone, "source_type": "gallery", "is_handwritten": "false"},
        headers=sender_hdrs,
    )
    assert r2.status_code == 201, r2.text
    b2 = r2.json()
    assert b2["customer_name"] in (None, "")
    assert b2["total_amount"] == 8500.0
    assert b2["verification_status"] == "VERIFIED", b2["checks"]

    # Scenario 4: Handwritten amount flagged -> NEEDS_MANUAL_REVIEW (never auto-approved)
    inv4_no = f"INV-{uuid.uuid4().hex[:6].upper()}"
    bill4_txt = (
        "SHOP NAME: ABC Electronics\n"
        "CUSTOMER NAME: Kiran\n"
        f"GSTIN: {VALID_GSTIN}\n"
        f"Invoice No: {inv4_no}\n"
        "Grand Total: 5000\n"
    ).encode("utf-8")
    r4 = client.post(
        "/api/v1/gateway/bills/verify",
        files={"file": ("bill4.txt", bill4_txt, "text/plain")},
        data={"recipient_phone": shop_phone, "source_type": "camera", "is_handwritten": "true"},
        headers=sender_hdrs,
    )
    assert r4.status_code == 201, r4.text
    assert r4.json()["verification_status"] == "NEEDS_MANUAL_REVIEW"

    # Scenario 5: Missing GSTIN -> NOT VERIFIED
    inv5_no = f"INV-{uuid.uuid4().hex[:6].upper()}"
    bill5_txt = (
        "SHOP NAME: ABC Electronics\n"
        f"Invoice No: {inv5_no}\n"
        "Grand Total: 3000\n"
    ).encode("utf-8")
    r5 = client.post(
        "/api/v1/gateway/bills/verify",
        files={"file": ("bill5.txt", bill5_txt, "text/plain")},
        data={"recipient_phone": shop_phone, "source_type": "gallery", "is_handwritten": "false"},
        headers=sender_hdrs,
    )
    assert r5.status_code == 201, r5.text
    assert r5.json()["verification_status"] != "VERIFIED"

    # Scenario 6: Malformed GSTIN format -> REJECTED
    inv6_no = f"INV-{uuid.uuid4().hex[:6].upper()}"
    bill6_txt = (
        "SHOP NAME: ABC Electronics\n"
        "GSTIN: INVALID123\n"
        f"Invoice No: {inv6_no}\n"
        "Grand Total: 4000\n"
    ).encode("utf-8")
    r6 = client.post(
        "/api/v1/gateway/bills/verify",
        files={"file": ("bill6.txt", bill6_txt, "text/plain")},
        data={"recipient_phone": shop_phone, "source_type": "gallery", "is_handwritten": "false"},
        headers=sender_hdrs,
    )
    assert r6.status_code == 201, r6.text
    assert r6.json()["verification_status"] == "REJECTED"

    # Scenario 6b: Real-world multi-line layout (Raj Traders / 33ABCDE1234F1Z5 / Bill To:\nRaj / Total Amount :21,000.00)
    # Name matching is OPTIONAL so paying to "Random Person" still verifies cleanly
    raj_inv = f"RT-2026-{uuid.uuid4().hex[:4].upper()}"
    raj_txt = (
        "Raj Traders\n"
        "GSTIN:33ABCDE1234F1Z5\n"
        "TAX INVOICE\n"
        "Bill To:\n"
        "Raj\n"
        "InvoiceNo\n"
        f":{raj_inv}\n"
        "InvoiceDate:27-12-2026\n"
        "Subtotal: 20,000.00\n"
        "CGST (2.5%): 500.00\n"
        "SGST (2.5%): 500.00\n"
        "Total Amount :21,000.00\n"
    ).encode("utf-8")
    r_raj = client.post(
        "/api/v1/gateway/bills/verify",
        files={"file": ("raj_bill.txt", raj_txt, "text/plain")},
        data={"recipient_phone": unrelated_phone, "source_type": "gallery", "is_handwritten": "false"},
        headers=sender_hdrs,
    )
    assert r_raj.status_code == 201, r_raj.text
    b_raj = r_raj.json()
    assert b_raj["business_name"] == "Raj Traders"
    assert b_raj["customer_name"] == "Raj"
    assert b_raj["invoice_number"] == raj_inv
    assert b_raj["gstin"] == "33ABCDE1234F1Z5"
    assert b_raj["total_amount"] == 21000.0
    assert b_raj["verification_status"] == "VERIFIED", b_raj["checks"]

    # Scenario 7: Blurry bill image -> detected & NOT auto-approved
    blurry_bytes = _render_bill_image(
        ["ABC Electronics", f"GSTIN: {VALID_GSTIN}", "Grand Total: 20000"],
        blur_radius=9.0,
    )
    r7 = client.post(
        "/api/v1/gateway/bills/verify",
        files={"file": ("blurry.png", blurry_bytes, "image/png")},
        data={"recipient_phone": shop_phone, "source_type": "camera", "is_handwritten": "false"},
        headers=sender_hdrs,
    )
    assert r7.status_code == 201, r7.text
    assert r7.json()["verification_status"] != "VERIFIED"

    # Scenario 8 & 9: Attempt to pay MORE than extracted bill amount (₹25,000 vs ₹20,000)
    r9 = client.post(
        "/api/v1/gateway/payments/initiate",
        json={
            "recipient_phone": shop_phone,
            "amount": 25000,
            "demo_pin": "2468",
            "idempotency_key": f"bill-over-{uuid.uuid4().hex[:8]}",
            "payment_type": "BILL_PAYMENT",
            "bill_document_id": b1["id"],
        },
        headers=sender_hdrs,
    )
    assert r9.status_code == 400, r9.text

    # Scenario 10: Attempt to pay LESS than extracted bill amount (₹15,000 vs ₹20,000)
    r10 = client.post(
        "/api/v1/gateway/payments/initiate",
        json={
            "recipient_phone": shop_phone,
            "amount": 15000,
            "demo_pin": "2468",
            "idempotency_key": f"bill-under-{uuid.uuid4().hex[:8]}",
            "payment_type": "BILL_PAYMENT",
            "bill_document_id": b1["id"],
        },
        headers=sender_hdrs,
    )
    assert r10.status_code == 400, r10.text

    # Scenario 11: Attempt to send payment to an UNRELATED recipient using ABC Electronics bill
    r11 = client.post(
        "/api/v1/gateway/payments/initiate",
        json={
            "recipient_phone": unrelated_phone,
            "amount": 20000,
            "demo_pin": "2468",
            "idempotency_key": f"bill-mismatch-{uuid.uuid4().hex[:8]}",
            "payment_type": "BILL_PAYMENT",
            "bill_document_id": b1["id"],
        },
        headers=sender_hdrs,
    )
    assert r11.status_code == 400, r11.text

    # Scenario 12: Valid bill payment with exact locked amount ₹20,000 to ABC Electronics
    # Verified bill payment must bypass the 1-hour gateway and transfer IMMEDIATELY (BILL_FAST_TRACK)
    r12 = client.post(
        "/api/v1/gateway/payments/initiate",
        json={
            "recipient_phone": shop_phone,
            "amount": 20000,
            "demo_pin": "2468",
            "idempotency_key": f"bill-valid-{uuid.uuid4().hex[:8]}",
            "payment_type": "BILL_PAYMENT",
            "bill_document_id": b1["id"],
        },
        headers=sender_hdrs,
    )
    assert r12.status_code == 201, r12.text
    pay = r12.json()
    assert pay["amount"] == 20000.0
    assert pay["payment_type"] == "BILL_PAYMENT"
    assert pay["gateway_mode"] == "BILL_FAST_TRACK"
    assert pay["status"] == "COMPLETED"

    # Scenario 13: Verified bill payment to UNKNOWN recipient ABOVE low unknown_contact_limit (₹1,000)
    # must STILL transfer IMMEDIATELY (BILL_FAST_TRACK), whereas a STANDARD payment goes to 1-hour gateway.
    r_low_lim = client.put(
        "/api/v1/security/limits",
        json={
            "daytime_limit": 25000,
            "nighttime_limit": 25000,
            "max_single_transaction": 50000,
            "known_contact_limit": 25000,
            "unknown_contact_limit": 1000,
            "daily_limit": 100000,
        },
        headers=sender_hdrs,
    )
    assert r_low_lim.status_code == 200, r_low_lim.text

    r_bill_unk = client.post(
        "/api/v1/gateway/payments/initiate",
        json={
            "recipient_phone": unrelated_phone,
            "amount": 21000,
            "demo_pin": "2468",
            "idempotency_key": f"bill-unk-{uuid.uuid4().hex[:8]}",
            "payment_type": "BILL_PAYMENT",
            "bill_document_id": b_raj["id"],
        },
        headers=sender_hdrs,
    )
    assert r_bill_unk.status_code == 201, r_bill_unk.text
    pay_unk = r_bill_unk.json()
    assert pay_unk["gateway_mode"] == "BILL_FAST_TRACK"
    assert pay_unk["status"] == "COMPLETED"

    r_std_unk = client.post(
        "/api/v1/gateway/payments/initiate",
        json={
            "recipient_phone": unrelated_phone,
            "amount": 5000,
            "demo_pin": "2468",
            "idempotency_key": f"std-unk-{uuid.uuid4().hex[:8]}",
            "payment_type": "STANDARD",
        },
        headers=sender_hdrs,
    )
    assert r_std_unk.status_code == 201, r_std_unk.text
    pay_std = r_std_unk.json()
    assert pay_std["gateway_mode"] == "ONE_HOUR_GATEWAY"
    assert pay_std["status"] == "PENDING_RELEASE"
