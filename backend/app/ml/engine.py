"""Core Module 2 AI Behaviour Analysis Engine.

Combines:
1. Statistical behavioural profiling (amounts, recipients, hours, frequency, intervals).
2. Feature engineering strictly using prior historical transactions (zero data leakage).
3. scikit-learn Isolation Forest anomaly detection pipeline (`StandardScaler` + `IsolationForest`).
4. Rule-based cold-start fallback for new users with insufficient transaction history.
5. Configurable risk scoring (0-100) with explainable indicators and recommended actions.
"""

from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.ml.config import DEFAULT_RISK_CONFIG, RiskScoringConfig
from app.ml.feature_engineering import (
    FEATURE_NAMES,
    build_statistical_profile,
    extract_transaction_features,
)

MODEL_DIR = Path(__file__).resolve().parent.parent.parent / "ml_models"


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class BehaviourAnalysisEngine:
    """Per-user behavioural profiling and Isolation Forest anomaly detection engine."""

    MODEL_VERSION = "m2-v1.0"

    def __init__(self, config: RiskScoringConfig = DEFAULT_RISK_CONFIG):
        self.config = config
        MODEL_DIR.mkdir(parents=True, exist_ok=True)

    def _model_path(self, user_id: str) -> Path:
        safe_id = "".join(ch for ch in user_id if ch.isalnum() or ch in ("-", "_"))
        return MODEL_DIR / f"isoforest_{safe_id}.joblib"

    def build_and_train(
        self,
        user_id: str,
        transactions: List[Dict[str, Any]],
        trusted_upi_ids: Optional[Set[str]] = None,
        persist_model: bool = True,
    ) -> Dict[str, Any]:
        """Build a statistical profile and, if enough history exists, train Isolation Forest."""
        sorted_txns = sorted(transactions, key=lambda x: _ensure_utc(x["created_at"]))
        profile = build_statistical_profile(sorted_txns, trusted_upi_ids=trusted_upi_ids)

        model_pipeline: Optional[Pipeline] = None
        model_path_str: Optional[str] = None
        model_mode = "rule_based_fallback"

        if len(sorted_txns) >= self.config.min_transactions_for_ml:
            feature_rows: List[List[float]] = []
            # Build training matrix causally: each row uses ONLY transactions strictly before it.
            # This prevents temporal data leakage during training.
            for idx, tx in enumerate(sorted_txns):
                prior = sorted_txns[:idx]
                partial_profile = build_statistical_profile(prior, trusted_upi_ids=trusted_upi_ids) if prior else profile
                vec, _ = extract_transaction_features(
                    candidate=tx,
                    prior_history=prior,
                    profile=partial_profile,
                    trusted_upi_ids=trusted_upi_ids,
                    burst_window_minutes=self.config.burst_window_minutes,
                )
                feature_rows.append(vec)

            X = np.asarray(feature_rows, dtype=np.float64)
            model_pipeline = Pipeline(
                steps=[
                    ("scaler", StandardScaler()),
                    (
                        "isolation_forest",
                        IsolationForest(
                            n_estimators=self.config.isolation_forest_n_estimators,
                            contamination=self.config.isolation_forest_contamination,
                            random_state=self.config.isolation_forest_random_state,
                        ),
                    ),
                ]
            )
            model_pipeline.fit(X)
            model_mode = "isolation_forest_hybrid"

            if persist_model:
                path = self._model_path(user_id)
                joblib.dump(
                    {
                        "pipeline": model_pipeline,
                        "feature_names": FEATURE_NAMES,
                        "model_version": self.MODEL_VERSION,
                        "trained_on_count": len(sorted_txns),
                    },
                    path,
                )
                model_path_str = str(path)

        return {
            "profile": profile,
            "model_mode": model_mode,
            "model_version": self.MODEL_VERSION,
            "model_path": model_path_str,
            "pipeline": model_pipeline,
        }

    def load_model(self, user_id: str, model_path: Optional[str] = None) -> Optional[Pipeline]:
        """Load a previously persisted Isolation Forest pipeline if available."""
        path = Path(model_path) if model_path else self._model_path(user_id)
        if not path.exists():
            return None
        try:
            artifact = joblib.load(path)
            return artifact.get("pipeline")
        except Exception:
            return None

    def analyze_transaction(
        self,
        candidate: Dict[str, Any],
        prior_history: List[Dict[str, Any]],
        profile: Optional[Dict[str, Any]] = None,
        trusted_upi_ids: Optional[Set[str]] = None,
        pipeline: Optional[Pipeline] = None,
        user_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Analyze a single transaction and return explainable risk assessment.

        Note: This engine identifies unusual behavioural patterns and produces
        explainable risk indicators; it does not guarantee detection of every fraud.
        """
        trusted_set = {u.strip().lower() for u in (trusted_upi_ids or set())}
        cand_time = _ensure_utc(candidate["created_at"])
        cand_amount = float(candidate["amount"])
        cand_upi = str(candidate["recipient_upi_id"]).strip().lower()
        cand_id = candidate.get("id")

        # Strict causal filter: only prior transactions
        valid_prior = [
            t
            for t in prior_history
            if _ensure_utc(t["created_at"]) < cand_time and (cand_id is None or t.get("id") != cand_id)
        ]

        active_profile = profile or build_statistical_profile(valid_prior, trusted_upi_ids=trusted_set)
        history_count = len(valid_prior)

        vec, features = extract_transaction_features(
            candidate=candidate,
            prior_history=valid_prior,
            profile=active_profile,
            trusted_upi_ids=trusted_set,
            burst_window_minutes=self.config.burst_window_minutes,
        )

        has_ml = history_count >= self.config.min_transactions_for_ml
        active_pipeline = pipeline
        if has_ml and active_pipeline is None and user_id:
            active_pipeline = self.load_model(user_id)
        if has_ml and active_pipeline is None:
            trained = self.build_and_train(
                user_id=user_id or "ephemeral",
                transactions=valid_prior,
                trusted_upi_ids=trusted_set,
                persist_model=False,
            )
            active_pipeline = trained["pipeline"]

        detection_mode = "isolation_forest_hybrid" if (has_ml and active_pipeline is not None) else "rule_based_fallback"
        anomalies: List[Dict[str, Any]] = []
        raw_score = 0.0
        ml_anomaly_flag = False
        ml_raw_score: Optional[float] = None

        w = self.config.weights

        if detection_mode == "isolation_forest_hybrid":
            # 1. Sudden amount increase
            ratio_avg = features["amount_to_avg_ratio"]
            ratio_med = features["amount_to_median_ratio"]
            zscore = features["amount_zscore"]
            if (
                ratio_avg >= self.config.amount_spike_ratio
                or ratio_med >= self.config.amount_spike_ratio
                or zscore >= self.config.amount_zscore_threshold
            ):
                contribution = w["AMOUNT_SPIKE"]
                if ratio_avg >= 5.0 or zscore >= 4.0:
                    contribution = min(38.0, contribution + 10.0)
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "AMOUNT_SPIKE",
                        "severity": "high" if ratio_avg >= 4.0 else "medium",
                        "contribution": round(contribution, 2),
                        "explanation": (
                            f"Transaction amount ₹{cand_amount:,.2f} is {ratio_avg:.1f}x your average "
                            f"(₹{active_profile.get('avg_amount', 0):,.2f}) and z-score {zscore:.2f}."
                        ),
                    }
                )

            # 2. Unusual hour
            normal_hours = set(active_profile.get("normal_hours", []))
            hour_share = features["hour_frequency_share"]
            if normal_hours and cand_time.hour not in normal_hours and hour_share < self.config.unusual_hour_min_share:
                contribution = w["UNUSUAL_HOUR"]
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "UNUSUAL_HOUR",
                        "severity": "medium",
                        "contribution": round(contribution, 2),
                        "explanation": (
                            f"Hour {cand_time.hour:02d}:00 UTC is outside your typical active hours "
                            f"{sorted(normal_hours)} (historical share: {hour_share * 100:.1f}%)."
                        ),
                    }
                )

            # 3. First-time vs rarely used recipient
            rec_count = int(features["recipient_txn_count"])
            is_trusted = features["recipient_is_trusted"] > 0.5
            if rec_count == 0 and not is_trusted:
                contribution = w["FIRST_TIME_RECIPIENT"]
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "FIRST_TIME_RECIPIENT",
                        "severity": "medium",
                        "contribution": round(contribution, 2),
                        "explanation": (
                            f"Recipient '{cand_upi}' has no prior transaction history and is not marked as trusted."
                        ),
                    }
                )
            elif rec_count <= self.config.rare_recipient_max_count and not is_trusted:
                contribution = w["RARE_RECIPIENT"]
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "RARE_RECIPIENT",
                        "severity": "low",
                        "contribution": round(contribution, 2),
                        "explanation": (
                            f"Recipient '{cand_upi}' is rarely used (only {rec_count} prior transaction(s)) and is not trusted."
                        ),
                    }
                )

            # 4. Multiple transactions within a short period (burst)
            burst_count = int(features["txns_in_burst_window"])
            if burst_count >= self.config.burst_min_count:
                contribution = w["BURST_ACTIVITY"]
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "BURST_ACTIVITY",
                        "severity": "high",
                        "contribution": round(contribution, 2),
                        "explanation": (
                            f"{burst_count} prior transaction(s) occurred within the last "
                            f"{self.config.burst_window_minutes} minutes (rapid burst pattern)."
                        ),
                    }
                )

            # 5. Unusual change in 24h transaction frequency
            freq_ratio = features["frequency_ratio_24h"]
            if freq_ratio >= self.config.frequency_surge_ratio and features["txns_in_last_24h"] >= 3:
                contribution = w["FREQUENCY_SURGE"]
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "FREQUENCY_SURGE",
                        "severity": "medium",
                        "contribution": round(contribution, 2),
                        "explanation": (
                            f"{int(features['txns_in_last_24h'])} transactions in the last 24h "
                            f"({freq_ratio:.1f}x your normal daily rate of {active_profile.get('daily_frequency', 0):.2f}/day)."
                        ),
                    }
                )

            # 6. Isolation Forest anomaly score
            X_cand = np.asarray([vec], dtype=np.float64)
            pred = int(active_pipeline.predict(X_cand)[0])
            ml_raw_score = float(active_pipeline.decision_function(X_cand)[0])
            if pred == -1:
                ml_anomaly_flag = True
                # Scale slightly by how negative the decision_function score is
                severity_boost = min(10.0, max(0.0, (-ml_raw_score) * 40.0))
                contribution = min(32.0, w["ML_ISOLATION_FOREST"] + severity_boost)
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "ML_ISOLATION_FOREST",
                        "severity": "high" if ml_raw_score < -0.1 else "medium",
                        "contribution": round(contribution, 2),
                        "explanation": (
                            f"Isolation Forest flagged this transaction's feature pattern as an outlier "
                            f"(decision score: {ml_raw_score:.4f})."
                        ),
                    }
                )
        else:
            # Rule-based cold-start fallback for new users with < min_transactions_for_ml
            if cand_amount >= self.config.cold_start_very_high_amount:
                contribution = 32.0
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "COLD_START_VERY_HIGH_AMOUNT",
                        "severity": "high",
                        "contribution": contribution,
                        "explanation": (
                            f"Amount ₹{cand_amount:,.2f} exceeds cold-start very-high threshold "
                            f"(₹{self.config.cold_start_very_high_amount:,.2f})."
                        ),
                    }
                )
            elif cand_amount >= self.config.cold_start_high_amount:
                contribution = 20.0
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "COLD_START_HIGH_AMOUNT",
                        "severity": "medium",
                        "contribution": contribution,
                        "explanation": (
                            f"Amount ₹{cand_amount:,.2f} exceeds cold-start high threshold "
                            f"(₹{self.config.cold_start_high_amount:,.2f})."
                        ),
                    }
                )

            if self.config.cold_start_night_start <= cand_time.hour <= self.config.cold_start_night_end:
                contribution = 16.0
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "COLD_START_LATE_NIGHT",
                        "severity": "medium",
                        "contribution": contribution,
                        "explanation": (
                            f"Transaction initiated at {cand_time.hour:02d}:00 UTC (late-night window)."
                        ),
                    }
                )

            if int(features["recipient_txn_count"]) == 0 and features["recipient_is_trusted"] < 0.5:
                contribution = 18.0
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "FIRST_TIME_RECIPIENT",
                        "severity": "medium",
                        "contribution": contribution,
                        "explanation": (
                            f"First-time untrusted recipient '{cand_upi}' during cold-start period "
                            f"({history_count}/{self.config.min_transactions_for_ml} txns)."
                        ),
                    }
                )

            if int(features["txns_in_burst_window"]) >= self.config.burst_min_count:
                contribution = 22.0
                raw_score += contribution
                anomalies.append(
                    {
                        "code": "BURST_ACTIVITY",
                        "severity": "high",
                        "contribution": contribution,
                        "explanation": (
                            f"{int(features['txns_in_burst_window'])} prior transactions in the last "
                            f"{self.config.burst_window_minutes} minutes."
                        ),
                    }
                )

        risk_score = round(min(100.0, max(0.0, raw_score)), 2)
        risk_category = self.config.classify_risk(risk_score)
        recommended_action = self.config.recommend_action(risk_category)

        return {
            "risk_score": risk_score,
            "risk_category": risk_category,
            "detection_mode": detection_mode,
            "ml_anomaly_flag": ml_anomaly_flag,
            "ml_raw_score": round(ml_raw_score, 4) if ml_raw_score is not None else None,
            "anomalies": anomalies,
            "recommended_action": recommended_action,
            "features": features,
            "history_count_used": history_count,
            "note": (
                "Risk indicators highlight unusual behavioural deviations and do not guarantee "
                "detection of every fraudulent transaction."
            ),
        }
