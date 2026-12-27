# KavachUPI — Feature Preservation Audit & Upgrade Plan

> **Rule:** **PRESERVE FIRST, EXTEND SECOND.** This upgrade extends the existing 5-module KavachUPI prototype without deleting, disabling, or replacing any existing feature, endpoint, model, or UI page.

---

## 1. Existing Modules & Features (Must Remain Unchanged)

| Module | Existing Implementation | Status |
|---|---|---|
| **Module 1: User Identity & Security Profile** | Registration, login, bcrypt password hashing, JWT session tracking/revocation, profile CRUD, mock UPI accounts, saved recipients & trusted contacts, per-contact `custom_limit`, `known_contact_limit`, `unknown_contact_limit`, daytime/night-time/single limits, Demo Authorization PIN, trusted devices, security activity logs | PRESERVED |
| **Module 2: AI Behaviour Analysis Engine** | Statistical profiling, 14 leak-free engineered features, per-user scikit-learn `IsolationForest` pipeline, cold-start rule-based fallback, 0–100 risk scoring & explainable anomalies | PRESERVED |
| **Module 3: Intelligent Transaction Security** | Risk-based verification tiers, velocity/split-transaction detection, system-curated `VerifiedBiller` allowlist, strict transaction state machine & audit trail, limit increase cooling-off delay | PRESERVED |
| **Module 4: Scam & Device Threat Detection** | Pretrained Hugging Face `shravan37/kavach-scam-classifier` (int8 ONNX + SentencePiece XLM-R), 11 Indian UPI contextual rules, legacy hybrid detector (`/api/v1/threats`), manual web safety toggles, Android Kotlin helper, scam awareness training | PRESERVED |
| **Module 5: Alerts, Recovery & Admin Dashboard** | Real-time in-app alerts, cancel pending txn from alert, notification preferences, simulated account freeze, Golden Hour (`1930` / `cybercrime.gov.in`) draft reporting, user analytics overview, RBAC admin dashboard (no passwords/PINs/OTPs exposed) | PRESERVED |

---

## 2. Existing API Endpoints (All Preserved)

- **Health**: `GET /health`
- **Auth (`/api/v1/auth`)**: `POST /register`, `POST /login`, `POST /logout`, `POST /change-password`, `GET /sessions`, `DELETE /sessions/{session_id}`
- **Profile (`/api/v1/profile`)**: `GET /me`, `PUT /me`, `GET /dashboard`, `GET /upi-accounts`, `POST /upi-accounts`, `PATCH /upi-accounts/{account_id}/primary`
- **Recipients (`/api/v1/recipients`)**: `GET /`, `POST /`, `PUT /{recipient_id}`, `PATCH /{recipient_id}/trust`, `DELETE /{recipient_id}`
- **Security (`/api/v1/security`)**: `GET /demo-pin/status`, `POST /demo-pin`, `POST /demo-pin/verify`, `GET /limits`, `PUT /limits`, `GET /devices`, `POST /devices`, `PATCH /devices/{device_id}/trust`, `DELETE /devices/{device_id}`, `GET /activity`
- **Transactions (`/api/v1/transactions`)**: `GET /`, `POST /simulate`
- **Behaviour (`/api/v1/behaviour`)**: `POST /profile/build`, `GET /profile`, `PUT /profile/update`, `POST /analyze`, `GET /risk-history`
- **Transaction Security (`/api/v1/tx-security`)**: `GET /billers`, `POST /initiate`, `POST /{txn_id}/verify`, `POST /{txn_id}/cancel`, `GET /{txn_id}`, `GET /`, `POST /limits/request-increase`, `POST /limits/apply/{request_id}`
- **Threats (`/api/v1/threats`)**: `POST /scan-message`, `GET /signals`, `PUT /signals`, `GET /training/scenarios`, `POST /training/submit`
- **Pretrained ONNX Scam Detection (`/api/scam-detection`)**: `POST /analyze`, `GET /health`, `GET /history`
- **Alerts, Recovery & Admin (`/api/v1`)**: `GET /alerts`, `PATCH /alerts/{alert_id}/read`, `GET /alerts/preferences`, `PUT /alerts/preferences`, `POST /recovery/freeze`, `POST /recovery/report`, `GET /recovery/reports`, `GET /analytics/overview`, `GET /admin/dashboard`

---

## 3. Existing Database Models (All Preserved)

`users`, `mock_upi_accounts`, `recipients`, `transaction_limit_configs`, `trusted_devices`, `user_sessions`, `transactions`, `security_activity_logs`, `user_behaviour_profiles`, `transaction_risk_assessments`, `verified_billers`, `secured_transactions`, `transaction_state_audits`, `limit_change_requests`, `device_threat_signals`, `scam_scan_logs`, `security_alerts`, `notification_preferences`, `fraud_reports`.

---

## 4. New Features Being Added (Additive Extensions)

1. **Registered Recipient Lookup (Part 2)**: Rate-limited GPay-style lookup by mobile number (`GET /api/v1/gateway/lookup?phone=...`) returning verified account name, masked phone, primary UPI ID, and saved-contact status.
2. **Saved Contact Fast-Track (Part 3)**: Integrated directly into the gateway decision engine (`saved & verified ≤ ₹10,000` → immediate; `saved & verified > ₹10,000` → 1-hour gateway; `registered unsaved` → 1-hour gateway; `unregistered` → reject). Still enforces Demo PIN, hard limits, critical fraud checks, velocity detection, and freeze status.
3. **One-Hour Protected Payment Gateway (Part 4)**: Isolated simulated gateway ledger with `PENDING_RELEASE`, 60-minute server-side `release_at`, atomic balance debit to protected pending ledger, recipient credit only upon release, automatic due-release processor, idempotency keys, fraud complaint freeze (`COMPLAINT_PENDING`), investigation record, and admin-authorised reversal (`REVERSED`) or resumed release (`RELEASED` / `COMPLETED`).
4. **Daily Transaction Ceiling (Part 5)**: Adds `daily_limit` column to `transaction_limit_configs` alongside existing `daytime_limit`, `nighttime_limit`, `max_single_transaction`, `known_contact_limit`, and `unknown_contact_limit`.
5. **AI Bill Payment & Verification (Part 6)**: Upload printed/handwritten bills (camera/gallery/PDF), extract fields (shop name, GSTIN, address, invoice number, invoice date, total amount, tax details), validate GSTIN checksum, detect duplicate invoices, verify recipient match, check manipulation heuristics, classify as `VERIFIED` / `NEEDS_MANUAL_REVIEW` / `REJECTED`. Verified bills may bypass the ordinary 1-hour gateway & ₹10,000 threshold (never bypassing Demo PIN, hard limits, critical fraud, or recipient verification).
6. **Real-Time Updates via SSE (Part 7)**: `GET /api/v1/events/stream` Server-Sent Events hub + React live subscription hook for instant payment status, balance updates, countdowns, complaint notifications, bill verification progress, and alerts — zero `window.location.reload()`.
7. **Extended Dashboards (Part 8)**: Extends Sender, Recipient (incoming/pending/released/frozen), and Admin dashboards (pending gateway transactions, fraud complaints, investigations, reversals, bill verifications) while keeping all existing analytics.

---

## 5. New Database Tables & Additive Columns

- **Additive column**: `transaction_limit_configs.daily_limit` (default `100000.00`)
- **Additive column**: `recipients.registered_user_id` (nullable FK to `users.id`)
- **New tables**:
  - `gateway_payments` (protected pending-payment ledger with unique `idempotency_key`, `status`, `release_at`, `gateway_mode`)
  - `gateway_complaints` (`COMPLAINT_PENDING`, `VERIFIED_REVERSED`, `REJECTED_RESUMED`)
  - `gateway_reversals` (immutable reversal record, unique `gateway_payment_id`)
  - `bill_documents` (file metadata, `sha256_hash`, extracted JSON fields, GSTIN validation, duplicate flag, `verification_status`)
  - `gateway_audit_logs` (immutable gateway & admin decision audit trail)

---

## 6. Files to Modify vs Create

- **Modified (additive, backward-compatible)**: `backend/app/models.py`, `backend/app/schemas.py`, `backend/app/main.py`, `backend/app/routers/security.py`, `frontend/src/types.ts`, `frontend/src/api.ts`, `frontend/src/App.tsx`, `frontend/src/components/SecurityView.tsx`, `frontend/src/components/AdminDashboardView.tsx`, `README.md`
- **Created (new)**: `backend/app/gateway/` (`__init__.py`, `events.py`, `bill_verifier.py`, `service.py`, `routes.py`), `backend/tests/test_gateway_upgrade.py`, `frontend/src/components/GatewayPaymentView.tsx`, `frontend/src/components/RecipientInboxView.tsx`, `FEATURE_PRESERVATION.md`

---

## 7. Backward Compatibility Considerations

- All existing API paths, request/response shapes, and database tables remain valid.
- Existing dev SQLite/PostgreSQL databases receive additive columns via `_ensure_new_columns()` in `main.py` lifespan.

---

## 8. Post-Implementation Verification Results (Executed)

- **Baseline pytest suite** (before upgrade): `11 passed, 1 warning in 32.41s`.
- **Full pytest suite** (after upgrade):
  - `test_module1.py`, `test_module2.py`, `test_module3.py`, `test_module4.py`, `test_module5_e2e.py`, `test_scam_detection.py`: **11/11 PASSED** (zero regressions).
  - `test_gateway_upgrade.py`: **2/2 PASSED** (`test_gstin_checksum_helper`, `test_gateway_upgrade_full_workflow` covering unregistered rejection, verified recipient lookup, saved contact ₹5k/₹10k immediate, idempotency retry, saved contact ₹15k 1-hour gateway, auto-release with no duplicate credit, unsaved recipient complaint freeze, admin `VERIFY_AND_REVERSE`, printed bill `VERIFIED` fast-track > ₹10k, duplicate bill `REJECTED`, handwritten bill `NEEDS_MANUAL_REVIEW`, invalid GSTIN `REJECTED`, admin overview).
- **Frontend build** (`tsc -b && vite build`): **PASSED** with 0 errors (`dist/assets/index-ZAHGmBQW.js`).
- **Fixed during testing**:
  - `app/gateway/bill_verifier.py`: removed non-ASCII `₹` from bytes regex literal.
  - `app/models.py`: added explicit `foreign_keys` on `User.recipients` / `Recipient.user` after adding `Recipient.registered_user_id`.
  - `app/gateway/service.py`: deduplicated `GatewayPayment.sender_txn_id` from `Transaction` history during velocity detection so a single gateway payment is never double-counted.

---

## 9. Incomplete / External Prototype Integrations (Honestly Disclosed)

1. **Authoritative Live GSTN/IRP API**: Not connected in this prototype; GSTIN is validated via official 15-character syntax + Mod-36 checksum locally (`gstin_authority_verified` stays `false`).
2. **External OCR Engine for Raw Camera/Image Pixels**: Text/PDF ASCII extraction is implemented; raw image OCR (e.g. Tesseract/Vision API) is optional, so users can also enter/confirm bill fields in the form during demo.
3. **Real Bank Escrow / UPI Debiting**: Isolated simulated ledger only. Real debiting, holding, and releasing require an authorised payment provider / sponsor bank.
