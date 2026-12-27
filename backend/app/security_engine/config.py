"""Configurable policy thresholds for KavachUPI Module 3."""

from dataclasses import dataclass


@dataclass
class TransactionSecurityPolicy:
    """Configurable thresholds for tiered controls, delays, velocity, and limit cooling-off."""

    # Tiered transaction controls (INR)
    additional_auth_threshold: float = 10000.0
    delay_threshold: float = 20000.0
    base_delay_minutes: int = 60  # ~1 hour risk-based delay

    # Velocity / split-transaction detection
    velocity_window_minutes: int = 30
    velocity_max_txns: int = 3
    velocity_max_combined_value: float = 25000.0
    velocity_max_new_recipients: int = 2
    rapid_consecutive_seconds: int = 180  # 3 minutes

    # Limit increase cooling-off delay
    limit_increase_cooling_off_minutes: int = 60

    # Demo OTP validity / prototype notice
    prototype_notice: str = (
        "PROTOTYPE NOTICE: Simulated holds and OTP checks are for demonstration only. "
        "KavachUPI never holds real bank funds and never collects real banking UPI PINs."
    )


DEFAULT_SECURITY_POLICY = TransactionSecurityPolicy()
