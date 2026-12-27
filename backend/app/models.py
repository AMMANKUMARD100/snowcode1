"""SQLAlchemy ORM models for KavachUPI Module 1 and cross-module integration."""

from datetime import datetime, timezone
import uuid

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def generate_uuid() -> str:
    return str(uuid.uuid4())


class User(Base):
    """Core user identity model."""

    __tablename__ = "users"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    full_name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, nullable=False, index=True)
    phone = Column(String(20), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)

    # Separate Demo Authorization PIN (never a real banking UPI PIN)
    demo_pin_hash = Column(String(255), nullable=True)
    demo_pin_updated_at = Column(DateTime(timezone=True), nullable=True)

    is_active = Column(Boolean, default=True, nullable=False)
    is_frozen = Column(Boolean, default=False, nullable=False)
    role = Column(String(20), default="user", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    # Relationships
    upi_accounts = relationship("MockUpiAccount", back_populates="user", cascade="all, delete-orphan")
    recipients = relationship("Recipient", back_populates="user", foreign_keys="Recipient.user_id", cascade="all, delete-orphan")
    limit_config = relationship(
        "TransactionLimitConfig", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    trusted_devices = relationship("TrustedDevice", back_populates="user", cascade="all, delete-orphan")
    sessions = relationship("UserSession", back_populates="user", cascade="all, delete-orphan")
    transactions = relationship("Transaction", back_populates="user", cascade="all, delete-orphan")
    activity_logs = relationship("SecurityActivityLog", back_populates="user", cascade="all, delete-orphan")
    behaviour_profile = relationship(
        "UserBehaviourProfile", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    risk_assessments = relationship(
        "TransactionRiskAssessment", back_populates="user", cascade="all, delete-orphan"
    )
    secured_transactions = relationship(
        "SecuredTransaction", back_populates="user", cascade="all, delete-orphan"
    )
    limit_change_requests = relationship(
        "LimitChangeRequest", back_populates="user", cascade="all, delete-orphan"
    )
    threat_signals = relationship(
        "DeviceThreatSignal", back_populates="user", cascade="all, delete-orphan"
    )
    scam_scan_logs = relationship(
        "ScamScanLog", back_populates="user", cascade="all, delete-orphan"
    )
    alerts = relationship(
        "SecurityAlert", back_populates="user", cascade="all, delete-orphan"
    )
    notification_pref = relationship(
        "NotificationPreference", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    fraud_reports = relationship(
        "FraudReport", back_populates="user", cascade="all, delete-orphan"
    )


class MockUpiAccount(Base):
    """Simulated UPI account for demonstration purposes only."""

    __tablename__ = "mock_upi_accounts"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    upi_id = Column(String(100), unique=True, nullable=False, index=True)
    bank_name = Column(String(100), nullable=False, default="Kavach Demo Bank")
    account_number_masked = Column(String(20), nullable=False, default="XXXX4821")
    balance = Column(Numeric(12, 2), nullable=False, default=25000.00)
    is_primary = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="upi_accounts")


class Recipient(Base):
    """Saved UPI recipients with trusted contact flag."""

    __tablename__ = "recipients"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    upi_id = Column(String(100), nullable=False)
    nickname = Column(String(60), nullable=True)
    is_trusted = Column(Boolean, default=False, nullable=False)
    trust_marked_at = Column(DateTime(timezone=True), nullable=True)
    custom_limit = Column(Numeric(12, 2), nullable=True)
    registered_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    notes = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="recipients", foreign_keys=[user_id])


class TransactionLimitConfig(Base):
    """User-configurable daytime, night-time, and single-transaction limits."""

    __tablename__ = "transaction_limit_configs"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    daytime_limit = Column(Numeric(12, 2), nullable=False, default=50000.00)
    nighttime_limit = Column(Numeric(12, 2), nullable=False, default=10000.00)
    daily_limit = Column(Numeric(12, 2), nullable=False, default=100000.00)
    max_single_transaction = Column(Numeric(12, 2), nullable=False, default=20000.00)
    known_contact_limit = Column(Numeric(12, 2), nullable=False, default=50000.00)
    unknown_contact_limit = Column(Numeric(12, 2), nullable=False, default=10000.00)
    daytime_start_hour = Column(Integer, nullable=False, default=6)
    daytime_end_hour = Column(Integer, nullable=False, default=22)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="limit_config")


class TrustedDevice(Base):
    """Registered and trusted devices for the user."""

    __tablename__ = "trusted_devices"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    device_name = Column(String(120), nullable=False)
    device_fingerprint = Column(String(128), nullable=False, index=True)
    device_type = Column(String(40), nullable=False, default="web")
    os_info = Column(String(80), nullable=True)
    browser_info = Column(String(80), nullable=True)
    ip_address = Column(String(64), nullable=True)
    is_trusted = Column(Boolean, default=True, nullable=False)
    last_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="trusted_devices")


class UserSession(Base):
    """Server-side tracked JWT sessions supporting revocation."""

    __tablename__ = "user_sessions"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_jti_hash = Column(String(64), unique=True, nullable=False, index=True)
    device_id = Column(String(36), ForeignKey("trusted_devices.id", ondelete="SET NULL"), nullable=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(255), nullable=True)
    is_revoked = Column(Boolean, default=False, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="sessions")


class Transaction(Base):
    """Simulated transaction history with extensible fields for fraud/risk modules."""

    __tablename__ = "transactions"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    sender_upi_id = Column(String(100), nullable=False)
    recipient_id = Column(String(36), ForeignKey("recipients.id", ondelete="SET NULL"), nullable=True)
    recipient_upi_id = Column(String(100), nullable=False)
    recipient_name = Column(String(120), nullable=False)
    amount = Column(Numeric(12, 2), nullable=False)
    note = Column(String(255), nullable=True)
    status = Column(String(30), nullable=False, default="completed")
    risk_score = Column(Numeric(5, 2), nullable=True)
    risk_flags = Column(Text, nullable=True)
    pin_verified = Column(Boolean, default=False, nullable=False)
    device_id = Column(String(36), ForeignKey("trusted_devices.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="transactions")


class SecurityActivityLog(Base):
    """Audit trail of security-relevant user events."""

    __tablename__ = "security_activity_logs"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(60), nullable=False, index=True)
    description = Column(String(255), nullable=False)
    ip_address = Column(String(64), nullable=True)
    device_info = Column(String(120), nullable=True)
    status = Column(String(30), nullable=False, default="success")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="activity_logs")


class UserBehaviourProfile(Base):
    """Module 2: Learned behavioural baseline profile for a user."""

    __tablename__ = "user_behaviour_profiles"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    transaction_count = Column(Integer, nullable=False, default=0)
    avg_amount = Column(Numeric(12, 2), nullable=False, default=0.00)
    median_amount = Column(Numeric(12, 2), nullable=False, default=0.00)
    std_amount = Column(Numeric(12, 2), nullable=False, default=0.00)
    daily_frequency = Column(Numeric(8, 3), nullable=False, default=0.000)
    weekly_frequency = Column(Numeric(8, 3), nullable=False, default=0.000)
    avg_interval_minutes = Column(Numeric(12, 2), nullable=False, default=0.00)
    median_interval_minutes = Column(Numeric(12, 2), nullable=False, default=0.00)
    top_recipients_json = Column(Text, nullable=False, default="[]")
    normal_hours_json = Column(Text, nullable=False, default="[]")
    hour_distribution_json = Column(Text, nullable=False, default="{}")
    common_amounts_json = Column(Text, nullable=False, default="[]")
    model_mode = Column(String(40), nullable=False, default="rule_based_fallback")
    model_version = Column(String(40), nullable=False, default="m2-v1.0")
    model_path = Column(String(255), nullable=True)
    profile_window_start = Column(DateTime(timezone=True), nullable=True)
    profile_window_end = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="behaviour_profile")


class TransactionRiskAssessment(Base):
    """Module 2: Risk score, anomalies, and explanations for an analysed transaction."""

    __tablename__ = "transaction_risk_assessments"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    transaction_id = Column(String(36), ForeignKey("transactions.id", ondelete="SET NULL"), nullable=True, index=True)
    recipient_upi_id = Column(String(100), nullable=False)
    amount = Column(Numeric(12, 2), nullable=False)
    transaction_hour = Column(Integer, nullable=False)
    risk_score = Column(Numeric(5, 2), nullable=False)
    risk_category = Column(String(20), nullable=False)
    detection_mode = Column(String(40), nullable=False)
    ml_anomaly_flag = Column(Boolean, default=False, nullable=False)
    ml_raw_score = Column(Numeric(8, 4), nullable=True)
    anomalies_json = Column(Text, nullable=False, default="[]")
    recommended_action = Column(String(255), nullable=False)
    features_json = Column(Text, nullable=False, default="{}")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="risk_assessments")


class VerifiedBiller(Base):
    """Module 3: System-curated verified biller allowlist (cannot be self-declared by users)."""

    __tablename__ = "verified_billers"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    biller_name = Column(String(120), nullable=False)
    upi_id = Column(String(100), unique=True, nullable=False, index=True)
    category = Column(String(60), nullable=False, default="utility")
    max_auto_exempt_amount = Column(Numeric(12, 2), nullable=False, default=50000.00)
    is_active = Column(Boolean, default=True, nullable=False)
    verified_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class SecuredTransaction(Base):
    """Module 3: State-managed transaction with risk-based verification, velocity, and simulated hold."""

    __tablename__ = "secured_transactions"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    sender_upi_id = Column(String(100), nullable=False)
    recipient_upi_id = Column(String(100), nullable=False, index=True)
    recipient_name = Column(String(120), nullable=False)
    amount = Column(Numeric(12, 2), nullable=False)
    note = Column(String(255), nullable=True)

    # State machine
    state = Column(String(40), nullable=False, default="INITIATED", index=True)
    risk_score = Column(Numeric(5, 2), nullable=True)
    risk_category = Column(String(20), nullable=True)
    risk_explanations_json = Column(Text, nullable=False, default="[]")
    velocity_flags_json = Column(Text, nullable=False, default="[]")
    is_verified_biller = Column(Boolean, default=False, nullable=False)
    requires_extra_confirmation = Column(Boolean, default=False, nullable=False)
    requires_otp = Column(Boolean, default=False, nullable=False)
    otp_verified = Column(Boolean, default=False, nullable=False)
    demo_otp_hash = Column(String(255), nullable=True)
    demo_pin_verified = Column(Boolean, default=False, nullable=False)
    user_confirmed = Column(Boolean, default=False, nullable=False)
    delay_until = Column(DateTime(timezone=True), nullable=True)
    delay_reason = Column(String(255), nullable=True)
    hold_reason = Column(String(255), nullable=True)
    limit_override_requested = Column(Boolean, default=False, nullable=False)
    limit_override_approved = Column(Boolean, default=False, nullable=False)
    module1_transaction_id = Column(String(36), ForeignKey("transactions.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="secured_transactions")
    audit_entries = relationship(
        "TransactionStateAudit", back_populates="transaction", cascade="all, delete-orphan"
    )


class TransactionStateAudit(Base):
    """Module 3: Immutable audit trail of every transaction state transition."""

    __tablename__ = "transaction_state_audits"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    secured_transaction_id = Column(
        String(36), ForeignKey("secured_transactions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_state = Column(String(40), nullable=True)
    to_state = Column(String(40), nullable=False)
    actor = Column(String(60), nullable=False, default="system")
    reason = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    transaction = relationship("SecuredTransaction", back_populates="audit_entries")


class LimitChangeRequest(Base):
    """Module 3: Pending limit increase requiring confirmation + cooling-off delay."""

    __tablename__ = "limit_change_requests"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    requested_daytime_limit = Column(Numeric(12, 2), nullable=False)
    requested_nighttime_limit = Column(Numeric(12, 2), nullable=False)
    requested_max_single = Column(Numeric(12, 2), nullable=False)
    status = Column(String(30), nullable=False, default="PENDING_COOLING_OFF")
    confirmed_by_user = Column(Boolean, default=False, nullable=False)
    cooling_off_until = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    applied_at = Column(DateTime(timezone=True), nullable=True)

    user = relationship("User", back_populates="limit_change_requests")


class DeviceThreatSignal(Base):
    """Module 4: User-consented boolean threat indicators shared with Modules 2 & 3.

    Never stores raw OTP values, UPI PINs, or unconsented SMS/call contents.
    """

    __tablename__ = "device_threat_signals"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    on_active_call = Column(Boolean, default=False, nullable=False)
    screen_sharing_active = Column(Boolean, default=False, nullable=False)
    unexpected_otp_alert = Column(Boolean, default=False, nullable=False)
    recent_scam_message_warning = Column(Boolean, default=False, nullable=False)
    sideloaded_app_risk = Column(Boolean, default=False, nullable=False)
    accessibility_abuse_risk = Column(Boolean, default=False, nullable=False)
    sms_permission_risk = Column(Boolean, default=False, nullable=False)
    remote_control_risk = Column(Boolean, default=False, nullable=False)
    source = Column(String(40), nullable=False, default="web_manual_toggle")
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="threat_signals")


class ScamScanLog(Base):
    """Module 4: Privacy-minimal summary of explicit user-initiated scam scans (no raw OTP/PIN stored)."""

    __tablename__ = "scam_scan_logs"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    scam_probability = Column(Numeric(5, 2), nullable=False)
    risk_classification = Column(String(20), nullable=False)
    detected_categories_json = Column(Text, nullable=False, default="[]")
    recommended_action = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="scam_scan_logs")


class SecurityAlert(Base):
    """Module 5: Real-time in-app security alerts linked to transactions and threats."""

    __tablename__ = "security_alerts"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_type = Column(String(60), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="info")  # info, medium, high, critical
    title = Column(String(160), nullable=False)
    message = Column(String(500), nullable=False)
    secured_transaction_id = Column(
        String(36), ForeignKey("secured_transactions.id", ondelete="SET NULL"), nullable=True
    )
    is_read = Column(Boolean, default=False, nullable=False)
    can_cancel = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="alerts")


class NotificationPreference(Base):
    """Module 5: User-configurable notification channels (stub integrations for email/SMS/push)."""

    __tablename__ = "notification_preferences"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    in_app_enabled = Column(Boolean, default=True, nullable=False)
    email_enabled = Column(Boolean, default=True, nullable=False)
    sms_enabled = Column(Boolean, default=False, nullable=False)
    push_enabled = Column(Boolean, default=True, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="notification_pref")


class FraudReport(Base):
    """Module 5: User-initiated suspicious transaction report & Golden Hour cybercrime draft."""

    __tablename__ = "fraud_reports"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    transaction_ref_id = Column(String(64), nullable=False, index=True)
    recipient_upi_id = Column(String(100), nullable=False)
    recipient_name = Column(String(120), nullable=False)
    amount = Column(Numeric(12, 2), nullable=False)
    transaction_timestamp = Column(DateTime(timezone=True), nullable=False)
    description = Column(String(1000), nullable=False)
    status = Column(String(30), nullable=False, default="DRAFT_PREPARED")
    portal_url = Column(String(255), nullable=False, default="https://cybercrime.gov.in/")
    helpline = Column(String(20), nullable=False, default="1930")
    user_approved = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="fraud_reports")


# ---------------------------------------------------------------------------
# Protected Payment Gateway Upgrade (Additive Tables — Preserves All Modules)
# ---------------------------------------------------------------------------

class BillDocument(Base):
    """Uploaded printed/handwritten bill document and AI verification result."""

    __tablename__ = "bill_documents"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    recipient_user_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    filename = Column(String(255), nullable=False)
    content_type = Column(String(100), nullable=False)
    source_type = Column(String(30), nullable=False, default="gallery")  # camera, gallery, pdf
    is_handwritten = Column(Boolean, default=False, nullable=False)
    file_size_bytes = Column(Integer, nullable=False, default=0)
    sha256_hash = Column(String(64), nullable=False, index=True)

    # Extracted fields
    business_name = Column(String(180), nullable=True)
    customer_name = Column(String(180), nullable=True)
    gstin = Column(String(20), nullable=True, index=True)
    business_address = Column(String(300), nullable=True)
    invoice_number = Column(String(80), nullable=True, index=True)
    invoice_date = Column(String(40), nullable=True)
    total_amount = Column(Numeric(12, 2), nullable=True)
    tax_details = Column(String(255), nullable=True)

    # Verification results
    verification_status = Column(String(30), nullable=False, default="NEEDS_MANUAL_REVIEW")  # VERIFIED, NEEDS_MANUAL_REVIEW, REJECTED
    gstin_syntax_valid = Column(Boolean, default=False, nullable=False)
    gstin_checksum_valid = Column(Boolean, default=False, nullable=False)
    gstin_authority_verified = Column(Boolean, default=False, nullable=False)
    is_duplicate = Column(Boolean, default=False, nullable=False)
    recipient_name_matched = Column(Boolean, default=False, nullable=False)
    manipulation_suspected = Column(Boolean, default=False, nullable=False)
    checks_json = Column(Text, nullable=False, default="[]")
    notes = Column(String(500), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class GatewayPayment(Base):
    """Protected payment ledger supporting immediate fast-track, 1-hour gateway, and verified bill payments."""

    __tablename__ = "gateway_payments"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    idempotency_key = Column(String(120), unique=True, nullable=False, index=True)

    sender_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    sender_upi_id = Column(String(100), nullable=False)
    recipient_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    recipient_upi_id = Column(String(100), nullable=False)
    recipient_verified_name = Column(String(120), nullable=False)
    recipient_masked_phone = Column(String(30), nullable=False)

    amount = Column(Numeric(12, 2), nullable=False)
    note = Column(String(255), nullable=True)
    is_saved_contact = Column(Boolean, default=False, nullable=False)
    payment_type = Column(String(30), nullable=False, default="STANDARD")  # STANDARD, BILL_PAYMENT
    bill_document_id = Column(String(36), ForeignKey("bill_documents.id", ondelete="SET NULL"), nullable=True)

    # Processing decision
    gateway_mode = Column(String(30), nullable=False, default="ONE_HOUR_GATEWAY")  # IMMEDIATE, ONE_HOUR_GATEWAY, BILL_FAST_TRACK
    status = Column(String(30), nullable=False, default="PENDING_RELEASE", index=True)  # PENDING_RELEASE, COMPLAINT_PENDING, COMPLETED, REVERSED, REJECTED
    release_at = Column(DateTime(timezone=True), nullable=True, index=True)
    released_at = Column(DateTime(timezone=True), nullable=True)

    # Risk & auth snapshot
    risk_score = Column(Numeric(5, 2), nullable=True)
    risk_category = Column(String(20), nullable=True)
    risk_explanations_json = Column(Text, nullable=False, default="[]")
    velocity_flags_json = Column(Text, nullable=False, default="[]")
    decision_reason = Column(String(500), nullable=False, default="")
    demo_pin_verified = Column(Boolean, default=False, nullable=False)

    # Linkage to Module 1 transaction history
    sender_txn_id = Column(String(36), ForeignKey("transactions.id", ondelete="SET NULL"), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class GatewayComplaint(Base):
    """Fraud complaint filed against a pending protected gateway payment."""

    __tablename__ = "gateway_complaints"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    gateway_payment_id = Column(
        String(36), ForeignKey("gateway_payments.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    complainant_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    category = Column(String(80), nullable=False)
    description = Column(String(1000), nullable=False)
    evidence_note = Column(String(500), nullable=True)
    status = Column(String(30), nullable=False, default="COMPLAINT_PENDING")  # COMPLAINT_PENDING, VERIFIED_REVERSED, REJECTED_RESUMED
    resolution_note = Column(String(500), nullable=True)
    resolved_by_admin_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)


class GatewayReversal(Base):
    """Immutable reversal ledger entry preventing duplicate refunds."""

    __tablename__ = "gateway_reversals"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    gateway_payment_id = Column(
        String(36), ForeignKey("gateway_payments.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    complaint_id = Column(
        String(36), ForeignKey("gateway_complaints.id", ondelete="SET NULL"), nullable=True
    )
    sender_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    amount = Column(Numeric(12, 2), nullable=False)
    reason = Column(String(500), nullable=False)
    authorized_by_admin_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class GatewayAuditLog(Base):
    """Immutable audit trail for all gateway ledger, complaint, release, and reversal events."""

    __tablename__ = "gateway_audit_logs"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    gateway_payment_id = Column(
        String(36), ForeignKey("gateway_payments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    actor_id = Column(String(36), nullable=True)
    actor_role = Column(String(30), nullable=False, default="system")
    event_type = Column(String(60), nullable=False)
    from_status = Column(String(30), nullable=True)
    to_status = Column(String(30), nullable=False)
    details = Column(String(500), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
