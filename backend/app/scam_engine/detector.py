"""Hybrid NLP + scikit-learn scam message detector for KavachUPI Module 4.

Combines:
1. TF-IDF + LogisticRegression classifier trained on synthetic SMS/chat messages.
2. Explainable rule-based phrase detector covering 7 common UPI scam patterns.
3. Redaction safeguard to avoid persisting or echoing numeric OTP/PIN sequences.
"""

import re
from typing import Any, Dict, List, Tuple

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline


# Pattern definitions for explainable phrase detection
SCAM_PATTERNS: List[Dict[str, Any]] = [
    {
        "category": "URGENT_PAYMENT",
        "label": "Urgent payment request",
        "weight": 0.22,
        "patterns": [
            r"\burgent(?:ly)?\b",
            r"\bimmediately\b",
            r"\bright now\b",
            r"\bwithin \d+ ?(?:min|minute|minutes|hour|hr)\b",
            r"\bpay now\b",
            r"\bsend money\b",
            r"\blast warning\b",
        ],
        "explanation": "Scammers create artificial urgency to prevent victims from pausing and verifying.",
    },
    {
        "category": "ARREST_OR_BLOCK_THREAT",
        "label": "Threat of arrest or account blocking",
        "weight": 0.28,
        "patterns": [
            r"\barrest\b",
            r"\bpolice\b",
            r"\bdigital arrest\b",
            r"\bcourt\b",
            r"\baccount (?:will be )?(?:blocked|suspended|frozen|deactivated)\b",
            r"\bkyc (?:expired|suspended|blocked)\b",
            r"\blegal action\b",
        ],
        "explanation": "Threats of arrest, legal action, or account suspension are classic intimidation tactics.",
    },
    {
        "category": "SECRECY_REQUEST",
        "label": "Request for secrecy",
        "weight": 0.20,
        "patterns": [
            r"\bdo not tell\b",
            r"\bdon'?t tell anyone\b",
            r"\bkeep (?:this )?(?:secret|confidential)\b",
            r"\bstay on the call\b",
            r"\bdo not disconnect\b",
            r"\bno one should know\b",
        ],
        "explanation": "Isolating the victim and demanding secrecy stops them from checking with family or their bank.",
    },
    {
        "category": "FAKE_CUSTOMER_SUPPORT",
        "label": "Fake customer support",
        "weight": 0.20,
        "patterns": [
            r"\bcustomer (?:care|support)\b",
            r"\bhelpline\b",
            r"\bcall this number\b",
            r"\brefund desk\b",
            r"\bkyc officer\b",
            r"\bbank executive\b",
            r"\bverification department\b",
        ],
        "explanation": "Legitimate banks and UPI apps do not contact you from personal numbers demanding payments.",
    },
    {
        "category": "OTP_OR_PIN_REQUEST",
        "label": "Request to share OTP or PIN",
        "weight": 0.34,
        "patterns": [
            r"\bshare (?:your |the )?otp\b",
            r"\bsend (?:your |the )?otp\b",
            r"\benter (?:your )?upi pin\b",
            r"\bshare (?:your )?pin\b",
            r"\btell me the (?:code|otp|pin)\b",
            r"\bverification code\b",
            r"\bapprove collect request\b",
        ],
        "explanation": "Never share an OTP or enter your UPI PIN to receive money or verify your account.",
    },
    {
        "category": "FAKE_REWARD_OR_REFUND",
        "label": "Fake refund or reward message",
        "weight": 0.22,
        "patterns": [
            r"\bwon\b",
            r"\blottery\b",
            r"\bcashback\b",
            r"\bprize\b",
            r"\breward\b",
            r"\bclaim (?:your )?(?:refund|prize|cashback)\b",
            r"\bclick (?:here|this link)\b",
            r"\bfree gift\b",
        ],
        "explanation": "Unsolicited prizes, cashback offers, or refund links often lead to phishing or collect-request scams.",
    },
    {
        "category": "REMOTE_ACCESS_APP",
        "label": "Request to install remote-access app",
        "weight": 0.34,
        "patterns": [
            r"\banydesk\b",
            r"\bteamviewer\b",
            r"\bquicksupport\b",
            r"\brustdesk\b",
            r"\bscreen share\b",
            r"\bshare your screen\b",
            r"\bdownload (?:this |the )?apk\b",
            r"\binstall remote\b",
        ],
        "explanation": "Remote-access apps and untrusted APKs let scammers view your screen, OTPs, and banking actions.",
    },
]


# Synthetic balanced training corpus for the TF-IDF + LogisticRegression classifier
_TRAINING_SAMPLES: List[Tuple[str, int]] = [
    # Scam messages (1)
    ("URGENT: Your bank account will be blocked in 10 minutes. Update KYC immediately or call customer care.", 1),
    ("Please download AnyDesk and share your screen with our bank executive for refund verification.", 1),
    ("Congratulations you won 50000 cashback! Click this link to claim your prize reward immediately.", 1),
    ("Police legal action: digital arrest notice. Do not tell anyone and stay on the call right now.", 1),
    ("To receive your refund, share the OTP and enter your UPI PIN on the collect request.", 1),
    ("Fake customer support helpline: send money immediately to avoid your account being suspended.", 1),
    ("Install TeamViewer QuickSupport APK right now so we can reverse the wrong transaction.", 1),
    ("Keep this confidential. Do not disconnect the call until you transfer the verification deposit.", 1),
    ("Last warning: your KYC expired today. Call this number and tell me the verification code.", 1),
    ("You have a pending lottery reward. Pay a small processing fee right now to claim refund.", 1),
    ("Account frozen due to suspicious activity. Send your OTP to our verification department immediately.", 1),
    ("Do not tell your family. Transfer funds to the safe account before court arrest order.", 1),
    ("Download this apk to get instant cashback reward directly in your UPI wallet.", 1),
    ("Customer support executive here: approve collect request to receive your electricity refund.", 1),
    ("Your parcel is seized by police. Stay on the call and send money within 15 minutes.", 1),
    ("Share your PIN immediately or your SIM and bank account will be deactivated today.", 1),
    # Benign messages (0)
    ("Hey, are we still meeting for lunch at 1 pm tomorrow?", 0),
    ("Thanks for sending the dinner split on UPI. Received!", 0),
    ("Your monthly electricity bill of Rs 1450 is generated. View it on the official portal.", 0),
    ("Mom: Please pick up milk and vegetables on your way home.", 0),
    ("Team standup moved to 10:30 am. Check calendar invite for the agenda.", 0),
    ("Your order from FreshMart has been delivered to your doorstep.", 0),
    ("Happy birthday! Wishing you a great year ahead.", 0),
    ("Rent for December paid successfully. Have a good weekend.", 0),
    ("Can you share the PDF notes from yesterday's lecture?", 0),
    ("Flight AI-502 is on time and departs from Terminal 2.", 0),
    ("Reminder: Dentist appointment scheduled for Friday at 4 pm.", 0),
    ("Coffee at BlueBean around 5?", 0),
    ("Project demo slides are ready in the shared folder.", 0),
    ("Good morning! Let me know when you reach the office.", 0),
    ("Your library book is due next Monday.", 0),
    ("Thanks for the update, I will review the document tonight.", 0),
]


def redact_sensitive_digits(text: str) -> str:
    """Mask 4-8 digit standalone codes so OTP/PIN values are never echoed back."""
    return re.sub(r"\b\d{4,8}\b", "[REDACTED_CODE]", text)


class ScamMessageDetector:
    """Hybrid ML + explainable pattern detector for SMS and chat messages."""

    def __init__(self) -> None:
        texts = [t for t, _ in _TRAINING_SAMPLES]
        labels = [y for _, y in _TRAINING_SAMPLES]
        self.pipeline = Pipeline(
            steps=[
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, stop_words="english")),
                ("clf", LogisticRegression(C=2.0, random_state=42)),
            ]
        )
        self.pipeline.fit(texts, labels)

    def analyze(self, message: str) -> Dict[str, Any]:
        """Analyse a user-submitted SMS/chat message for scam indicators."""
        cleaned = (message or "").strip()
        lowered = cleaned.lower()

        # 1. ML probability (0.0 - 1.0)
        ml_prob = float(self.pipeline.predict_proba([cleaned])[0][1])

        # 2. Explainable rule-based phrase matching
        suspicious_phrases: List[str] = []
        detected_categories: List[Dict[str, str]] = []
        rule_score = 0.0

        for rule in SCAM_PATTERNS:
            matched_in_cat: List[str] = []
            for pat in rule["patterns"]:
                for m in re.finditer(pat, lowered, flags=re.IGNORECASE):
                    phrase = m.group(0)
                    if phrase not in matched_in_cat:
                        matched_in_cat.append(phrase)
                    if phrase not in suspicious_phrases:
                        suspicious_phrases.append(phrase)
            if matched_in_cat:
                rule_score += float(rule["weight"])
                detected_categories.append(
                    {
                        "category": rule["category"],
                        "label": rule["label"],
                        "explanation": rule["explanation"],
                    }
                )

        rule_score = min(1.0, rule_score)

        # Combine ML and rule-based signals (hybrid score 0-100)
        if detected_categories:
            combined_prob = min(0.99, max(rule_score, 0.45 * ml_prob + 0.55 * rule_score))
        else:
            combined_prob = min(0.95, ml_prob * 0.7)

        scam_probability = round(combined_prob * 100.0, 2)

        if scam_probability <= 29:
            risk_classification = "Low"
            action = "No major scam indicators detected, but still verify unexpected payment requests independently."
        elif scam_probability <= 49:
            risk_classification = "Medium"
            action = "Be cautious. Independently verify the sender using an official contact number before paying."
        elif scam_probability <= 74:
            risk_classification = "High"
            action = "Likely scam attempt. Do not pay, do not share any OTP/PIN, and end any active call."
        else:
            risk_classification = "Critical"
            action = "High-confidence scam indicators! Stop immediately, disconnect any call, do not install apps, and report to your bank or cybercrime portal (1930)."

        if detected_categories:
            explanation = " ".join(cat["explanation"] for cat in detected_categories)
        else:
            explanation = "No known high-risk scam phrases matched. ML classifier found low similarity to common scam templates."

        return {
            "scam_probability": scam_probability,
            "ml_probability": round(ml_prob * 100.0, 2),
            "rule_score": round(rule_score * 100.0, 2),
            "risk_classification": risk_classification,
            "suspicious_phrases": suspicious_phrases,
            "detected_categories": detected_categories,
            "explanation": explanation,
            "recommended_action": action,
            "redacted_preview": redact_sensitive_digits(cleaned[:240]),
        }
