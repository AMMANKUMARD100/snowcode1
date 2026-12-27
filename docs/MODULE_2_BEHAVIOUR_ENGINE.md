# KavachUPI — Module 2: AI Behaviour Analysis Engine

## 1. Overview & Limitations
Module 2 learns a user's normal UPI transaction habits from Module 1's historical transactions and trusted recipients, then scores new or candidate transactions for **unusual behavioural deviations**.

> **Important disclaimer:** This engine does **not** claim to detect every fraud. It surfaces explainable risk indicators (0–100 score) and recommended security actions so users and downstream modules can respond appropriately.

---

## 2. Database Models (Reusing Module 1 Schema)
Added to `kavachupi/backend/app/models.py`:
- **`user_behaviour_profiles`**: Stores each user's learned baseline (`transaction_count`, `avg_amount`, `median_amount`, `std_amount`, `daily_frequency`, `weekly_frequency`, `avg_interval_minutes`, `median_interval_minutes`, `top_recipients_json`, `normal_hours_json`, `hour_distribution_json`, `common_amounts_json`, `model_mode`, `model_version`, `model_path`).
- **`transaction_risk_assessments`**: Persists every risk analysis (`risk_score`, `risk_category`, `detection_mode`, `ml_anomaly_flag`, `ml_raw_score`, `anomalies_json`, `recommended_action`, `features_json`, optional FK `transaction_id` linked back to Module 1 `transactions`).

When `POST /api/v1/behaviour/analyze` references an existing `transaction_id`, it also populates `transactions.risk_score` and `transactions.risk_flags` in Module 1.

---

## 3. Feature Engineering & Data Leakage Prevention
Implemented in `kavachupi/backend/app/ml/feature_engineering.py`.

Every feature vector (`FEATURE_NAMES`, 14 features) is computed **strictly from transactions occurring prior to the target transaction timestamp** (`created_at < candidate.created_at` and excluding the candidate's own ID):

1. `amount` — Transaction amount (₹)
2. `amount_to_avg_ratio` — Candidate amount / historical mean amount
3. `amount_to_median_ratio` — Candidate amount / historical median amount
4. `amount_zscore` — `(amount - avg) / std`
5. `hour_sin`, `hour_cos` — Cyclical encoding of transaction hour (0–23 UTC)
6. `hour_frequency_share` — Fraction of prior transactions occurring in that hour
7. `is_first_time_recipient` — `1.0` if never paid before, else `0.0`
8. `recipient_txn_count` — Count of prior transactions to this recipient
9. `recipient_is_trusted` — `1.0` if marked trusted in Module 1 `recipients`
10. `txns_in_burst_window` — Count of prior transactions in the last 15 minutes
11. `txns_in_last_24h` — Count of prior transactions in the last 24 hours
12. `frequency_ratio_24h` — `txns_in_last_24h / baseline_daily_frequency`
13. `minutes_since_last_txn` — Time elapsed since the immediately preceding transaction

During training in `BehaviourAnalysisEngine.build_and_train()`, each training row uses **only** `sorted_txns[:idx]` (strict causal prefix) to prevent temporal data leakage.

---

## 4. Model & Risk Scoring Architecture
Implemented in `kavachupi/backend/app/ml/engine.py` and configurable via `kavachupi/backend/app/ml/config.py`:

- **Model**: scikit-learn `Pipeline([("scaler", StandardScaler()), ("isolation_forest", IsolationForest(n_estimators=120, contamination=0.08, random_state=42))])`, persisted per user with `joblib`.
- **Cold-start fallback**: When a user has fewer than `min_transactions_for_ml = 12` transactions, the engine switches to `rule_based_fallback` (high/very-high absolute amount, late-night window 00:00–05:00 UTC, first-time untrusted recipient, and burst activity).
- **Risk categories (0–100)**:
  - `0–29`: **Low** — Allow transaction normally and continue routine monitoring.
  - `30–49`: **Medium** — Proceed with standard authorization and log an informational alert.
  - `50–74`: **High** — Require explicit user confirmation, display warning details, and re-verify Demo Authorization PIN.
  - `75–100`: **Critical** — Temporarily hold transaction, notify user immediately, and require manual review before retrying.
- **Detected anomaly codes**:
  - `AMOUNT_SPIKE`
  - `UNUSUAL_HOUR`
  - `FIRST_TIME_RECIPIENT`
  - `RARE_RECIPIENT`
  - `BURST_ACTIVITY`
  - `FREQUENCY_SURGE`
  - `ML_ISOLATION_FOREST`
  - Cold-start variants: `COLD_START_HIGH_AMOUNT`, `COLD_START_VERY_HIGH_AMOUNT`, `COLD_START_LATE_NIGHT`

---

## 5. FastAPI Endpoints (`/api/v1/behaviour`)
All endpoints require a valid Module 1 Bearer JWT session.

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/v1/behaviour/profile/build` | Build behavioural profile from Module 1 transactions (optional `include_synthetic_if_empty=true` for demos) and train Isolation Forest if `>= 12` transactions exist. |
| `GET` | `/api/v1/behaviour/profile` | Retrieve the user's current behavioural profile. |
| `PUT` | `/api/v1/behaviour/profile/update` | Recompute profile and retrain Isolation Forest from latest Module 1 transaction history. |
| `POST` | `/api/v1/behaviour/analyze` | Score an individual transaction (candidate or existing `transaction_id`), persist assessment, and return score, category, anomalies, explanations, and recommended action. |
| `GET` | `/api/v1/behaviour/risk-history` | Retrieve persisted risk assessments (`?risk_category=` filter supported). |

---

## 6. Test Suite (`tests/test_module2.py`)
1. `test_ml_engine_synthetic_chronological_split_no_leakage` — Generates 45 normal baseline transactions, trains `IsolationForest`, then evaluates normal + anomalous future scenarios chronologically.
2. `test_cold_start_rule_based_fallback` — Verifies fallback rules when history has `< 12` transactions.
3. `test_module2_api_integration_with_module1` — Tests registration, trusted recipient, seeded Module 1 transactions, profile build/get/update, candidate risk analysis, and risk history retrieval.
