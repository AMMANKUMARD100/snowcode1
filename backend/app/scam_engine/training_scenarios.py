"""Simulated scam & safe messages for Module 4 Scam Awareness Training."""

from typing import Any, Dict, List

TRAINING_SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "scam-1",
        "sender": "VM-KYCINF",
        "channel": "SMS",
        "message": "URGENT: Your bank account will be blocked in 20 minutes due to KYC expired. Call customer care and share your OTP immediately.",
        "is_suspicious": True,
        "indicators": [
            "Artificial urgency ('URGENT', 'in 20 minutes')",
            "Threat of account blocking",
            "Fake customer care call request",
            "Asking to share OTP",
        ],
        "explanation": "Banks never threaten to block accounts in 20 minutes via SMS or ask for your OTP over a call.",
    },
    {
        "id": "safe-1",
        "sender": "BESCOM",
        "channel": "SMS",
        "message": "Your monthly electricity bill of Rs 1,240 is generated. Please pay on the official portal before the 25th.",
        "is_suspicious": False,
        "indicators": [],
        "explanation": "Normal utility bill reminder without threats, secrecy, suspicious links, or requests for OTP/PIN.",
    },
    {
        "id": "scam-2",
        "sender": "+91-98XXXXXX11",
        "channel": "WhatsApp",
        "message": "I am a bank executive helping with your refund. Please download AnyDesk and share your screen. Do not disconnect the call.",
        "is_suspicious": True,
        "indicators": [
            "Fake customer support ('bank executive')",
            "Remote-access app request ('AnyDesk')",
            "Screen-sharing request",
            "Isolating tactic ('Do not disconnect the call')",
        ],
        "explanation": "Never install remote-access apps like AnyDesk/TeamViewer for refunds or banking help.",
    },
    {
        "id": "scam-3",
        "sender": "POLICE-ALERT",
        "channel": "Chat",
        "message": "Digital arrest warrant issued! Legal action will start if you tell anyone. Stay on the call and send money to our verification account now.",
        "is_suspicious": True,
        "indicators": [
            "Threat of arrest / legal action ('Digital arrest')",
            "Secrecy demand ('if you tell anyone')",
            "Forced call persistence ('Stay on the call')",
            "Urgent payment request",
        ],
        "explanation": "Law enforcement never conducts 'digital arrest' over video/phone calls or asks for UPI transfers.",
    },
    {
        "id": "safe-2",
        "sender": "Priya (Saved Contact)",
        "channel": "Chat",
        "message": "Hey, thanks for covering coffee yesterday! Sending you the Rs 250 split on UPI now.",
        "is_suspicious": False,
        "indicators": [],
        "explanation": "Normal message from a known friend acknowledging a small payment split.",
    },
    {
        "id": "scam-4",
        "sender": "REWARD-HUB",
        "channel": "SMS",
        "message": "Congratulations! You won a Rs 25,000 lottery cashback prize. Click this link and approve the collect request with your UPI PIN to claim reward.",
        "is_suspicious": True,
        "indicators": [
            "Unsolicited lottery/cashback prize",
            "Phishing link prompt",
            "Trick to approve collect request / enter UPI PIN",
        ],
        "explanation": "You NEVER need to enter your UPI PIN or approve a collect request to receive money or cashback.",
    },
]
