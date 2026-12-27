# KavachUPI — Module 4: Scam & Device Threat Detection

## 1. Platform Limitations & Privacy Principles
- **Web Browser Limitations**: A web application **cannot** inspect installed Android apps, detect active phone calls, read SMS messages, or reliably detect OS-level screen sharing. On the web, KavachUPI provides **user-controlled safety toggles** (`I am currently on a call`, `Screen sharing may be active`, `I received an unexpected OTP`).
- **Optional Android Integration**: [KavachDeviceSignals.kt](file:///c:/Users/Amman%20kumar%20D/Downloads/zecathon/kavachupi/android/KavachDeviceSignals.kt) demonstrates the native Kotlin helper that checks call state, external displays, sideloaded apps, accessibility abuse, SMS permissions, and known remote-control packages **locally** with explicit user consent, transmitting **only boolean threat flags** (`source="android_native"`).
- **Zero OTP/PIN Collection**: Never requests or transmits actual OTPs or real banking UPI PINs. `redact_sensitive_digits()` masks 4–8 digit codes in scan previews, and raw SMS text is never stored permanently in the database.

---

## 2. Hybrid NLP Scam Message Detector
Implemented in `kavachupi/backend/app/scam_engine/detector.py`:
- **ML model**: scikit-learn `Pipeline(TfidfVectorizer(ngram_range=(1,2)), LogisticRegression)` trained on synthetic scam/benign SMS & chat samples.
- **Explainable rule layer**: Covers 7 scam categories:
  1. `URGENT_PAYMENT`
  2. `ARREST_OR_BLOCK_THREAT`
  3. `SECRECY_REQUEST`
  4. `FAKE_CUSTOMER_SUPPORT`
  5. `OTP_OR_PIN_REQUEST`
  6. `FAKE_REWARD_OR_REFUND`
  7. `REMOTE_ACCESS_APP`
- Returns `scam_probability` (0–100), `risk_classification` (`Low`/`Medium`/`High`/`Critical`), `suspicious_phrases`, `detected_categories`, `explanation`, and `recommended_action`.

---

## 3. Integration with Module 2 & Module 3
- High/Critical message scans automatically set `recent_scam_message_warning=true` on `device_threat_signals`.
- Module 3 (`POST /api/v1/tx-security/initiate`) reads `device_threat_signals` and applies up to `+45` risk boost (`MODULE4_THREAT_SIGNAL`) with human-readable warnings.

---

## 4. API Endpoints (`/api/v1/threats`)
| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/threats/scan-message` | Analyse user-submitted SMS/chat message (no raw message saved). |
| `GET` | `/api/v1/threats/signals` | Fetch active boolean threat flags, risk boost, warnings, and platform limitations. |
| `PUT` | `/api/v1/threats/signals` | Update manual web safety toggles or consented Android boolean flags. |
| `GET` | `/api/v1/threats/training/scenarios` | List simulated messages for scam awareness training. |
| `POST` | `/api/v1/threats/training/submit` | Submit answer and receive score, expected indicators, and explanation. |
