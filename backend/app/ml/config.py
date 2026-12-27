"""Configurable risk scoring weights, thresholds, and model parameters for Module 2."""

from dataclasses import dataclass, field
from typing import Dict


@dataclass
class RiskScoringConfig:
    """Configurable parameters for behaviour profiling and anomaly scoring."""

    # Minimum historical transactions required to train per-user Isolation Forest.
    # Users below this threshold use rule-based fallback detection.
    min_transactions_for_ml: int = 12

    # Isolation Forest hyperparameters
    isolation_forest_contamination: float = 0.08
    isolation_forest_n_estimators: int = 120
    isolation_forest_random_state: int = 42

    # Risk category bands (0-100 inclusive)
    low_risk_max: float = 29.0
    medium_risk_max: float = 49.0
    high_risk_max: float = 74.0

    # Anomaly detection thresholds
    amount_spike_ratio: float = 2.5        # >= 2.5x average/median triggers spike
    amount_zscore_threshold: float = 2.5   # z-score >= 2.5 triggers spike
    rare_recipient_max_count: int = 1      # <= 1 historical txn = rare recipient
    burst_window_minutes: int = 15         # short period window
    burst_min_count: int = 2               # >= 2 prior txns in window (making this the 3rd+)
    frequency_surge_ratio: float = 2.5     # recent 24h count vs normal daily average
    unusual_hour_min_share: float = 0.03   # < 3% of historical txns in this hour

    # Cold-start absolute thresholds (used when history < min_transactions_for_ml)
    cold_start_high_amount: float = 10000.0
    cold_start_very_high_amount: float = 25000.0
    cold_start_night_start: int = 0
    cold_start_night_end: int = 5

    # Risk contribution weights (combined and capped at 100)
    weights: Dict[str, float] = field(
        default_factory=lambda: {
            "AMOUNT_SPIKE": 28.0,
            "UNUSUAL_HOUR": 16.0,
            "FIRST_TIME_RECIPIENT": 20.0,
            "RARE_RECIPIENT": 12.0,
            "BURST_ACTIVITY": 22.0,
            "FREQUENCY_SURGE": 18.0,
            "ML_ISOLATION_FOREST": 24.0,
        }
    )

    def classify_risk(self, score: float) -> str:
        """Classify a 0-100 risk score into risk category."""
        if score <= self.low_risk_max:
            return "Low"
        if score <= self.medium_risk_max:
            return "Medium"
        if score <= self.high_risk_max:
            return "High"
        return "Critical"

    def recommend_action(self, category: str) -> str:
        """Return recommended security action for a given risk category."""
        actions = {
            "Low": "Allow transaction normally and continue routine monitoring.",
            "Medium": "Proceed with standard authorization and log an informational alert.",
            "High": "Require explicit user confirmation, display warning details, and re-verify Demo Authorization PIN.",
            "Critical": "Temporarily hold transaction, notify user immediately, and require manual review before retrying.",
        }
        return actions.get(category, actions["Low"])


DEFAULT_RISK_CONFIG = RiskScoringConfig()
