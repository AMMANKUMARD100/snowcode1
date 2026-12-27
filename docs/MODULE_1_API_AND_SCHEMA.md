# KavachUPI — Module 1: User Identity & Security Profile

## 1. Database Schema (PostgreSQL / SQLAlchemy)

All models live in `kavachupi/backend/app/models.py` and are designed to be reused by Modules 2–5.

| Table | Purpose | Key Columns & Integration Notes |
|---|---|---|
| `users` | Core user identity | `id` (UUID), `full_name`, `email` (unique), `phone` (unique), `password_hash` (bcrypt), `demo_pin_hash` (bcrypt, nullable), `is_active`, `created_at`, `updated_at` |
| `mock_upi_accounts` | Simulated UPI accounts | `id`, `user_id` (FK), `upi_id` (unique), `bank_name`, `account_number_masked`, `balance` (`Numeric(12,2)`), `is_primary` |
| `recipients` | Saved & trusted contacts | `id`, `user_id` (FK), `name`, `upi_id`, `nickname`, `is_trusted`, `trust_marked_at`, `notes` |
| `transaction_limit_configs` | Daytime/night-time/single limits | `id`, `user_id` (FK unique), `daytime_limit`, `nighttime_limit`, `max_single_transaction`, `daytime_start_hour`, `daytime_end_hour` |
| `trusted_devices` | Registered & trusted devices | `id`, `user_id` (FK), `device_name`, `device_fingerprint`, `device_type`, `ip_address`, `is_trusted`, `last_seen_at` |
| `user_sessions` | Server-side JWT session tracking | `id`, `user_id` (FK), `token_jti_hash` (SHA-256), `device_id` (FK), `is_revoked`, `expires_at` |
| `transactions` | Simulated transaction history | `id`, `user_id` (FK), `sender_upi_id`, `recipient_id` (FK), `recipient_upi_id`, `amount`, `status`, `pin_verified`, `risk_score`, `risk_flags` (extensible for Modules 2–5) |
| `security_activity_logs` | Audit trail | `id`, `user_id` (FK), `event_type`, `description`, `ip_address`, `status`, `created_at` |

## 2. PIN Security Design
- **Separate Demo Authorization PIN**: Stored in `users.demo_pin_hash` using `bcrypt` (cost 12).
- **Never a real UPI PIN**: Clearly labeled in UI and API responses (`DemoPinStatusResponse.disclaimer`).
- **Zero exposure**: PIN values are never returned in API responses or written to `security_activity_logs`.

## 3. REST API Endpoints (`/api/v1`)

### Authentication & Sessions (`/api/v1/auth`)
- `POST /register` — Register user, create default limits, mock UPI account, device, and JWT session.
- `POST /login` — Authenticate with email/password and issue tracked JWT session.
- `POST /logout` — Revoke current JWT session.
- `POST /change-password` — Verify current password and update `password_hash`.
- `GET /sessions` — List active/recent sessions.
- `DELETE /sessions/{session_id}` — Revoke a specific session.

### Profile & Mock UPI (`/api/v1/profile`)
- `GET /me` — Get current user profile.
- `PUT /me` — Update `full_name` or `phone`.
- `GET /dashboard` — Aggregated dashboard summary (balance, counts, recent transactions, limits, activity).
- `GET /upi-accounts` — List mock UPI accounts.
- `POST /upi-accounts` — Create a new mock UPI account.
- `PATCH /upi-accounts/{account_id}/primary` — Set primary mock UPI account.

### Recipients (`/api/v1/recipients`)
- `GET /` — List saved recipients (`?trusted_only=true` supported).
- `POST /` — Add a saved recipient.
- `PUT /{recipient_id}` — Edit recipient details.
- `PATCH /{recipient_id}/trust` — Toggle trusted status.
- `DELETE /{recipient_id}` — Remove recipient.

### Security Settings (`/api/v1/security`)
- `GET /demo-pin/status` — Check if Demo Authorization PIN is configured.
- `POST /demo-pin` — Set or update Demo Authorization PIN.
- `POST /demo-pin/verify` — Verify Demo Authorization PIN.
- `GET /limits` — Get daytime, night-time, and single transaction limits.
- `PUT /limits` — Update transaction limits.
- `GET /devices` — List registered devices.
- `POST /devices` — Register a new device.
- `PATCH /devices/{device_id}/trust` — Toggle device trust.
- `DELETE /devices/{device_id}` — Remove device.
- `GET /activity` — List security activity logs.

### Transactions (`/api/v1/transactions`)
- `GET /` — List simulated transaction history.
- `POST /simulate` — Verify Demo Authorization PIN, enforce single/daytime/night-time limits, deduct mock balance, and record transaction.
