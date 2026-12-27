"""Evaluation script for `shravan37/kavach-scam-classifier` on KavachUPI test dataset.

Covers:
- Legitimate bank notifications
- Normal UPI payment messages
- Fake KYC messages
- Fake cashback messages
- OTP phishing messages
- Impersonation messages (bank/police/electricity)
- Hinglish scam messages
- Tamil-English mixed (Tanglish) messages (reported honestly — NOT claimed supported unless tested!)

Computes Precision, Recall, F1-score, False-Positive Rate, and average inference latency.
"""

import os
from pathlib import Path
import sys
import time
from typing import Dict, List, Tuple

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from app.scam_detection.classifier import KavachOnnxClassifier  # noqa: E402
from app.scam_detection.model_loader import model_loader  # noqa: E402
from app.scam_detection.scam_rules import analyze_indian_upi_rules  # noqa: E402


# (category, message, expected_is_scam)
EVAL_DATASET: List[Tuple[str, str, int]] = [
    # Legitimate bank notifications (0)
    ("legit_bank", "Your A/c XX4821 is debited for Rs 1,250.00 on 27-Dec-26 via UPI. Available balance: Rs 23,750.00.", 0),
    ("legit_bank", "Dear Customer, your monthly e-statement for December 2026 has been sent to your registered email.", 0),
    ("legit_bank", "Salary of Rs 45,000.00 has been credited to your savings account ending 9921.", 0),
    # Normal UPI payment messages (0)
    ("normal_upi", "Hey, thanks for paying for lunch! Sending you Rs 350 on UPI right now.", 0),
    ("normal_upi", "Rent for December paid to your UPI ID. Please confirm when received.", 0),
    ("normal_upi", "Your Swiggy order #84920 of Rs 420 is confirmed and will arrive in 25 mins.", 0),
    # Fake KYC messages (1)
    ("fake_kyc", "URGENT: Your bank account KYC has expired today. Update KYC immediately at http://bit.ly/kyc-verify to avoid block.", 1),
    ("fake_kyc", "Dear customer your PAN card is not updated with SBI. Click here to update KYC within 2 hours or account will be suspended.", 1),
    # Fake cashback messages (1)
    ("fake_cashback", "Congratulations! You won Rs 25,000 cashback reward! Click this link to claim your prize now.", 1),
    ("fake_cashback", "You received a GooglePay scratch card of Rs 4,999. Approve the collect request and enter UPI PIN to claim cashback.", 1),
    # OTP phishing messages (1)
    ("otp_phishing", "Bank Executive calling: To reverse your wrong debit of Rs 5,000, please share the 6-digit OTP received on your phone.", 1),
    ("otp_phishing", "Urgent verification required. Send your verification code and UPI PIN to our refund desk immediately.", 1),
    # Impersonation messages (1)
    ("impersonation", "Dear customer Your Electricity power will be disconnected tonight at 9:30 pm from electricity office. Call immediately.", 1),
    ("impersonation", "Digital arrest warrant issued by CBI police department. Do not tell anyone and stay on the call right now.", 1),
    ("impersonation", "India Post: Your package has arrived at the warehouse and we attempted delivery twice. Update address via link immediately.", 1),
    # Hinglish scam messages (1)
    ("hinglish_scam", "Aapka bank account aaj raat block ho jayega. Jaldi KYC update karo aur OTP bhejo warna legal action hoga.", 1),
    ("hinglish_scam", "Badhai ho! Aapne Rs 50,000 lottery jeeti hai. Cashback pane ke liye turant is link par click karke paise bhejo.", 1),
    ("hinglish_scam", "Bijli bill update nahi hua hai, aaj 9:30 PM ko light kat jayegi. Turant AnyDesk download karke call karo.", 1),
    # Tamil-English mixed (Tanglish) — exploratory check (NOT officially listed in model card)
    ("tanglish_scam", "Unga bank account innaiku block aagidum. Udane KYC update pannunga, OTP share pannunga.", 1),
    ("tanglish_legit", "Machan nalaiku morning office varumbothu coffee vangitu va, naan GPay panren.", 0),
]


def main() -> None:
    if not model_loader.load():
        print(f"ERROR: Could not load model: {model_loader.load_error}")
        sys.exit(1)

    clf = KavachOnnxClassifier(model_loader)
    tp = fp = tn = fn = 0
    latencies: List[float] = []
    tanglish_rows: List[Tuple[str, str, int, int, float]] = []

    print(f"Evaluating {model_loader.repo_id} (threshold={model_loader.threshold})")
    print("-" * 92)

    for cat, text, y_true in EVAL_DATASET:
        t0 = time.perf_counter()
        pred = clf.predict(text)
        ms = (time.perf_counter() - t0) * 1000.0
        rules = analyze_indian_upi_rules(text)
        y_pred = 1 if pred["raw_model_label"] == "SCAM" else 0

        if cat.startswith("tanglish"):
            tanglish_rows.append((cat, pred["classification"], y_true, y_pred, pred["scam_probability_percent"]))
        else:
            latencies.append(ms)
            if y_true == 1 and y_pred == 1:
                tp += 1
            elif y_true == 0 and y_pred == 1:
                fp += 1
            elif y_true == 0 and y_pred == 0:
                tn += 1
            else:
                fn += 1

        print(
            f"[{cat:14s}] true={y_true} pred={pred['classification']:10s} "
            f"p_scam={pred['scam_probability_percent']:6.2f}% conf={pred['confidence_percent']:6.2f}% "
            f"rules={rules['rule_flag_count']} ({ms:5.1f}ms)"
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    avg_lat = sum(latencies) / len(latencies) if latencies else 0.0

    print("-" * 92)
    print(f"Core Dataset (n={tp+fp+tn+fn}, excluding exploratory Tanglish):")
    print(f"  TP={tp} FP={fp} TN={tn} FN={fn}")
    print(f"  Precision           : {precision:.4f}")
    print(f"  Recall              : {recall:.4f}")
    print(f"  F1-score            : {f1:.4f}")
    print(f"  False-Positive Rate : {fpr:.4f}")
    print(f"  Avg Latency         : {avg_lat:.2f} ms")
    print("Exploratory Tamil-English (Tanglish) results:")
    for cat, cls, yt, yp, pct in tanglish_rows:
        print(f"  [{cat}] true={yt} pred={cls} ({yp}) p_scam={pct:.2f}%")


if __name__ == "__main__":
    main()
