# KavachUPI — Integrated UPI Fraud Prevention Prototype

KavachUPI is a 5-module fintech security prototype combining **FastAPI**, **PostgreSQL/SQLAlchemy**, **scikit-learn**, and a responsive light-blue & white **React + TypeScript** interface.

> **Prototype Disclaimer:** KavachUPI uses simulated UPI accounts, a separate **Demo Authorization PIN**, simulated holds (`ON_HOLD`), and simulated OTP checks. It never collects real banking UPI PINs or real OTPs, cannot hold or reverse real bank funds, and never auto-submits cybercrime complaints.

---

## Architecture Overview

```text
kavachupi/
├── backend/
│   ├── app/
│   │   ├── main.py                       # FastAPI app mounting all 5 modules
│   │   ├── models.py                     # Unified SQLAlchemy models (PostgreSQL / SQLite)
│   │   ├── schemas.py                    # Pydantic v2 validation schemas
│   │   ├── security.py                   # bcrypt hashing + JWT session helpers
│   │   ├── deps.py                       # Auth, RBAC (require_admin), audit logging
│   │   ├── ml/                           # Module 2: Isolation Forest & feature engineering
│   │   ├── security_engine/              # Module 3: State machine, velocity & policy engine
│   │   ├── scam_engine/                  # Module 4: Hybrid NLP scam detector & training mode
│   │   └── routers/
│   │       ├── auth.py                   # Module 1: Registration, login, sessions
│   │       ├── profile.py                # Module 1: Profile, dashboard, mock UPI accounts
│   │       ├── recipients.py             # Module 1: Recipients & trusted contacts
│   │       ├── security.py               # Module 1: Demo PIN, limits, devices, activity logs
│   │       ├── transactions.py           # Module 1: Simulated transaction history
│   │       ├── behaviour.py              # Module 2: Profile build/update, risk analyze/history
│   │       ├── tx_security.py            # Module 3: Secured transactions, billers, cooling-off
│   │       ├── threats.py                # Module 4: Scam scanner, device threat flags, training
│   │       └── alerts_recovery.py        # Module 5: Alerts, freeze, Golden Hour 1930, Admin
│   └── tests/                            # Pytest suite (test_module1..test_module5_e2e)
├── frontend/                             # React + TypeScript + Vite (light blue & white UI)
├── android/KavachDeviceSignals.kt        # Optional native Android boolean threat flag helper
└── docs/                                 # Detailed per-module documentation
```

---

## Modules Included
1. **Module 1 — User Identity & Security Profile** (`docs/MODULE_1_API_AND_SCHEMA.md`)
2. **Module 2 — AI Behaviour Analysis Engine** (`docs/MODULE_2_BEHAVIOUR_ENGINE.md`)
3. **Module 3 — Intelligent Transaction Security** (`docs/MODULE_3_TRANSACTION_SECURITY.md`)
4. **Module 4 — Scam & Device Threat Detection** (`docs/MODULE_4_SCAM_AND_DEVICE_THREATS.md`)
   - Powered by pretrained Hugging Face ONNX model **[`shravan37/kavach-scam-classifier`](https://huggingface.co/shravan37/kavach-scam-classifier)** (`kavach.int8.onnx` + `sentencepiece.bpe.model`, XLM-R tokenization, max 128 tokens, decision threshold `0.35`).
   - API endpoints:
     - `POST /api/scam-detection/analyze`
     - `GET /api/scam-detection/health`
     - `GET /api/scam-detection/history`
   - Environment settings (`.env`):
     - `SCAM_MODEL_REPO_ID=shravan37/kavach-scam-classifier`
     - `SCAM_MODEL_DIR=` (optional local folder containing `kavach.int8.onnx` & `sentencepiece.bpe.model`)
     - `SCAM_MODEL_THRESHOLD=0.35`
     - `SCAM_AUTO_DOWNLOAD=true`
   - Run evaluation script: `.\.venv\Scripts\python.exe scripts\evaluate_scam_model.py`
5. **Module 5 — Alerts, Recovery & Admin Dashboard** (real-time alerts with cancel action, simulated account freeze, Golden Hour `1930` / `cybercrime.gov.in` reporting assistant, user analytics, and RBAC-protected admin dashboard).
6. **Upgrade — Registered Recipient Lookup, 1-Hour Protected Gateway, AI Bill Payment & Live SSE** (`FEATURE_PRESERVATION.md`):
   - **Registered Recipient Lookup**: `GET /api/v1/gateway/lookup?phone=...` (rate-limited, masked phone, verified account name).
   - **Saved Contact Fast-Track**: Saved & verified ≤ `₹10,000` → `IMMEDIATE`; `> ₹10,000` or unsaved → `ONE_HOUR_GATEWAY` (`PENDING_RELEASE`, 60-min server-side `release_at`). Never bypasses Demo PIN, hard limits, daily ceiling, velocity checks, or critical fraud checks.
   - **Fraud Complaint & Admin Resolution**: `POST /api/v1/gateway/payments/{id}/complaint` freezes release immediately (`COMPLAINT_PENDING`); admins resolve via `POST /api/v1/admin/gateway/complaints/{complaint_id}/resolve` (`VERIFY_AND_REVERSE` or `REJECT_AND_RESUME`).
   - **AI Bill Payment**: `POST /api/v1/gateway/bills/verify` validates Mod-36 GSTIN checksum, duplicates, recipient match, manipulation markers, and handwritten routing (`VERIFIED` / `NEEDS_MANUAL_REVIEW` / `REJECTED`).
   - **Real-Time SSE Updates**: `GET /api/v1/events/stream?token=...` updates balances, countdowns, alerts, and complaint statuses with zero `window.location.reload()`.

---

## Quick Start

### 1. Backend (FastAPI)
```bash
cd kavachupi/backend
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env   # Optionally point DATABASE_URL to PostgreSQL
uvicorn app.main:app --reload --port 8000
```
Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`

### 2. Frontend (React + TypeScript)
```bash
cd kavachupi/frontend
npm install --legacy-peer-deps
npm run dev
```
Open `http://localhost:5173`.

### 3. Run Automated Tests
```bash
cd kavachupi/backend
.\.venv\Scripts\python.exe -m pytest -v
```

### 4. Demo Credentials
Register any user from the UI (**Create Account** tab) — a mock UPI account (`<name>@kavachupi`, ₹25,000 balance) and default limits are created automatically. To test the **Admin Monitoring Dashboard**, set `role = 'admin'` on your demo user row in the database.
