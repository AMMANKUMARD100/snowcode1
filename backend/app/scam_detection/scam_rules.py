"""Contextual Indian UPI scam rule-based layer.

These rules complement the pretrained `shravan37/kavach-scam-classifier` model.
They extract explainable suspicious phrases and contextual warnings across 10+
common Indian fraud patterns WITHOUT blindly overriding the model's prediction.
"""

import re
from typing import Any, Dict, List


INDIAN_UPI_RULES: List[Dict[str, Any]] = [
    {
        "category": "FAKE_KYC_UPDATE",
        "label": "Fake KYC update",
        "severity": "high",
        "patterns": [
            r"\bkyc\s+(?:expired|pending|suspended|blocked|update|verification|incomplete)\b",
            r"\bupdate\s+(?:your\s+)?kyc\b",
            r"\bpan\s+(?:card\s+)?(?:expired|update|link|blocked)\b",
            r"\baadhaar\s+(?:link|update|suspended)\b",
        ],
        "explanation": "Scammers send fake KYC/PAN/Aadhaar update alerts to trick users into sharing credentials or clicking phishing links.",
    },
    {
        "category": "UPI_COLLECT_REQUEST_SCAM",
        "label": "UPI collect request scam",
        "severity": "high",
        "patterns": [
            r"\bcollect\s+request\b",
            r"\bapprove\s+(?:the\s+)?(?:request|payment|collect)\b",
            r"\baccept\s+(?:the\s+)?(?:request|payment)\s+to\s+receive\b",
            r"\bscan\s+(?:this\s+)?qr\s+to\s+receive\b",
            r"\benter\s+pin\s+to\s+receive\b",
        ],
        "explanation": "You NEVER need to approve a collect request, scan a QR code, or enter your UPI PIN to receive money.",
    },
    {
        "category": "FAKE_CASHBACK_OFFER",
        "label": "Fake cashback or reward offer",
        "severity": "medium",
        "patterns": [
            r"\bcashback\b",
            r"\bclaim\s+(?:your\s+)?(?:prize|reward|cashback|refund|bonus)\b",
            r"\blottery\b",
            r"\bwon\s+(?:rs\.?|inr|₹)?\s*[\d,]+\b",
            r"\bfree\s+gift\b",
            r"\bscratch\s+card\b",
        ],
        "explanation": "Unsolicited cashback, lottery, or prize claims are frequently used to lure victims into phishing links or debit requests.",
    },
    {
        "category": "ELECTRICITY_DISCONNECTION",
        "label": "Electricity disconnection threat",
        "severity": "high",
        "patterns": [
            r"\belectricity\s+(?:power\s+)?will\s+be\s+disconnected\b",
            r"\bpower\s+will\s+be\s+disconnected\b",
            r"\bprevious\s+month\s+bill\s+not\s+updated\b",
            r"\belectricity\s+office\b",
            r"\bdisconnection\s+tonight\b",
        ],
        "explanation": "Fake electricity disconnection threats (often citing 9:30 PM tonight) pressure victims into calling fraudsters or installing remote apps.",
    },
    {
        "category": "FAKE_BANK_SUPPORT",
        "label": "Fake bank or customer support",
        "severity": "high",
        "patterns": [
            r"\bcustomer\s+(?:care|support)\b",
            r"\bbank\s+executive\b",
            r"\bkyc\s+officer\b",
            r"\brefund\s+desk\b",
            r"\bhelpline\b",
            r"\bcall\s+(?:this|our)\s+number\b",
            r"\baccount\s+(?:will\s+be\s+)?(?:blocked|suspended|frozen|deactivated)\b",
        ],
        "explanation": "Real banks and UPI providers do not send personal phone numbers demanding urgent action to prevent account blocking.",
    },
    {
        "category": "OTP_OR_UPI_PIN_REQUEST",
        "label": "OTP or UPI PIN request",
        "severity": "critical",
        "patterns": [
            r"\bshare\s+(?:your\s+|the\s+)?(?:otp|pin|mpin|cvv)\b",
            r"\bsend\s+(?:your\s+|the\s+)?(?:otp|pin|code)\b",
            r"\benter\s+(?:your\s+)?upi\s+pin\b",
            r"\btell\s+me\s+the\s+(?:otp|pin|code)\b",
            r"\bverification\s+code\b",
            r"\botp\s+(?:batao|bhejo|share)\b",
        ],
        "explanation": "Never share an OTP, MPIN, CVV, or UPI PIN with anyone — no legitimate support team ever asks for them.",
    },
    {
        "category": "FAKE_GOVERNMENT_AUTHORITY",
        "label": "Fake government / police authority",
        "severity": "critical",
        "patterns": [
            r"\bdigital\s+arrest\b",
            r"\barrest\s+(?:warrant|order|notice)\b",
            r"\b(?:police|cbi|ed|customs|ncb|court|income\s+tax)\s+(?:case|notice|action|department|officer)\b",
            r"\blegal\s+action\b",
            r"\bparcel\s+(?:seized|held)\b",
            r"\bchallan\s+pending\b",
            r"\bindia\s+post\b.{0,40}\b(?:address|delivery|warehouse)\b",
        ],
        "explanation": "Law enforcement and government agencies never threaten 'digital arrest' over calls/messages or demand UPI transfers.",
    },
    {
        "category": "INVESTMENT_OR_JOB_SCAM",
        "label": "Investment or job scam",
        "severity": "high",
        "patterns": [
            r"\bearn\s+(?:rs\.?|inr|₹)?\s*[\d,]+\s*(?:per\s+day|daily|per\s+month|weekly)\b",
            r"\bwork\s+from\s+home\b",
            r"\bpart[\s-]time\s+job\b",
            r"\btelegram\s+(?:task|group|job)\b",
            r"\bguaranteed\s+returns?\b",
            r"\bdouble\s+your\s+money\b",
            r"\bprepaid\s+task\b",
        ],
        "explanation": "Messages promising high daily earnings, simple Telegram tasks, or guaranteed investment returns are classic task/investment scams.",
    },
    {
        "category": "SUSPICIOUS_PAYMENT_LINK",
        "label": "Suspicious payment or shortened link",
        "severity": "medium",
        "patterns": [
            r"https?://(?:bit\.ly|tinyurl\.com|cutt\.ly|t\.co|rb\.gy|goo\.gl|is\.gd)/\S+",
            r"https?://[^\s]*(?:kyc|verify|refund|reward|cashback|upi|claim|post|bill)[^\s]*",
            r"\bclick\s+(?:here|this\s+link|the\s+link)\b",
            r"\bdownload\s+(?:this\s+|the\s+)?apk\b",
        ],
        "explanation": "Shortened or look-alike URLs and APK download links frequently lead to credential harvesting or malware.",
    },
    {
        "category": "URGENT_MONEY_TRANSFER",
        "label": "Urgent money-transfer request",
        "severity": "high",
        "patterns": [
            r"\burgent(?:ly)?\b",
            r"\bimmediately\b",
            r"\bright\s+now\b",
            r"\bwithin\s+\d+\s*(?:min|mins|minute|minutes|hr|hour|hours)\b",
            r"\bsend\s+money\b",
            r"\btransfer\s+(?:now|immediately|funds)\b",
            r"\bjaldi\s+(?:bhejo|pay|transfer)\b",
            r"\bpaise\s+(?:bhejo|transfer)\b",
            r"\bdo\s+not\s+tell\s+anyone\b",
            r"\bstay\s+on\s+the\s+call\b",
        ],
        "explanation": "Urgency and secrecy ('immediately', 'do not tell anyone', 'jaldi bhejo') are used to prevent victims from pausing to verify.",
    },
    {
        "category": "REMOTE_ACCESS_APP",
        "label": "Remote-access app risk",
        "severity": "critical",
        "patterns": [
            r"\banydesk\b",
            r"\bteamviewer\b",
            r"\bquicksupport\b",
            r"\brustdesk\b",
            r"\bshare\s+your\s+screen\b",
        ],
        "explanation": "Remote-access apps allow fraudsters to view your screen, OTPs, and control payment apps.",
    },
]


def analyze_indian_upi_rules(message: str) -> Dict[str, Any]:
    """Extract contextual Indian UPI scam rule matches and suspicious phrases."""
    lowered = message.lower()
    suspicious_phrases: List[str] = []
    matched_rules: List[Dict[str, Any]] = []

    for rule in INDIAN_UPI_RULES:
        hits: List[str] = []
        for pat in rule["patterns"]:
            for match in re.finditer(pat, lowered, flags=re.IGNORECASE):
                phrase = match.group(0).strip()
                if phrase and phrase.lower() not in [h.lower() for h in hits]:
                    hits.append(phrase)
                if phrase and phrase.lower() not in [p.lower() for p in suspicious_phrases]:
                    suspicious_phrases.append(phrase)
        if hits:
            matched_rules.append(
                {
                    "category": rule["category"],
                    "label": rule["label"],
                    "severity": rule["severity"],
                    "matched_phrases": hits,
                    "explanation": rule["explanation"],
                }
            )

    return {
        "suspicious_phrases": suspicious_phrases,
        "matched_rules": matched_rules,
        "rule_flag_count": len(matched_rules),
        "has_critical_rule": any(r["severity"] == "critical" for r in matched_rules),
    }
