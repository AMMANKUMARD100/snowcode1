# KavachUPI — Module 3: Intelligent Transaction Security

## 1. Prototype & Responsibility Notice
> **IMPORTANT:** This module is a security prototype. Simulated holds (`ON_HOLD`) and OTP verification flows are **not** real bank-side fund holds. Only a participating bank or authorised UPI payment provider can hold, release, or authenticate real funds. Module 3 integrates exclusively with Module 1's **Demo Authorization PIN** and never collects or stores real banking UPI PINs.

---

## 2. Database Models
Added to `kavachupi/backend/app/models.py`:
- **`verified_billers`**: System-curated allowlist of pre-verified billers (`biller_name`, `upi_id`, `category`, `max_auto_exempt_amount`, `is_active`). Users cannot self-label arbitrary recipients as verified billers.
- **`secured_transactions`**: Tracks each state-managed transaction, Module 2 risk score & explanations, velocity flags, verified biller flag, confirmation/OTP/Demo PIN flags, cooling-off delay (`delay_until`), simulated hold reason, and link to Module 1 `transactions`.
- **`transaction_state_audits`**: Immutable audit log of every state transition (`from_state`, `to_state`, `actor`, `reason`, `created_at`).
- **`limit_change_requests`**: Pending limit increases requiring `confirmed_by_user=true` and a 60-minute cooling-off period (`cooling_off_until`) before application.

---

## 3. Security Policy & State Machine
Implemented in `kavachupi/backend/app/security_engine/`:
- **States (`state_machine.py`)**: `INITIATED`, `RISK_ANALYSIS_PENDING`, `AUTHENTICATION_REQUIRED`, `DELAYED`, `ON_HOLD`, `APPROVED`, `CANCELLED`, `REJECTED`. Illegal transitions raise `InvalidStateTransitionError`.
- **Risk-based verification**:
  - `Low` (0–29): Standard Demo PIN authentication.
  - `Medium` (30–49): Additional explicit confirmation + Demo PIN.
  - `High` (50–74): Simulated OTP + explicit confirmation + Demo PIN.
  - `Critical` (75–100): Temporary simulated hold (`ON_HOLD`) + simulated OTP + explicit confirmation + Demo PIN.
- **Tiered controls (`config.py`)**:
  - Above `₹10,000`: Additional confirmation required (unless system-verified biller exception).
  - Above `₹20,000`: Context-aware ~60-minute risk-based delay when risk is `Medium`/`High`, velocity flags trigger, or recipient is untrusted (non-biller).
- **Velocity / Split-transaction detection (`velocity.py`)**: Rolling 30-minute window checks transaction count (`>= 3`), combined value (`>= ₹25,000`), multiple distinct new recipients (`>= 2`), and rapid consecutive transfers (`<= 180s`).

---

## 4. FastAPI Endpoints (`/api/v1/tx-security`)
All endpoints require a valid Module 1 Bearer JWT session.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/tx-security/billers` | List system-curated verified billers eligible for immediate-payment exception. |
| `POST` | `/api/v1/tx-security/initiate` | Initiate transaction, consume Module 2 risk analysis, run velocity/limit/tier checks, transition state, and return required actions. |
| `POST` | `/api/v1/tx-security/{txn_id}/verify` | Verify Demo PIN (plus confirmation, simulated OTP, and override if required) and approve transaction atomically. |
| `POST` | `/api/v1/tx-security/{txn_id}/cancel` | Cancel a non-terminal secured transaction. |
| `GET` | `/api/v1/tx-security/{txn_id}` | Fetch secured transaction with full `audit_trail`. |
| `GET` | `/api/v1/tx-security` | List user's secured transactions (`?state=` filter supported). |
| `POST` | `/api/v1/tx-security/limits/request-increase` | Request a limit increase (requires explicit confirmation + 60-min cooling-off). |
| `POST` | `/api/v1/tx-security/limits/apply/{request_id}` | Apply a pending limit increase after cooling-off has elapsed. |
