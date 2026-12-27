"""Pydantic v2 request and response schemas with strict validation."""

from datetime import datetime
from decimal import Decimal
import re
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


UPI_REGEX = re.compile(r"^[a-zA-Z0-9._-]{2,50}@[a-zA-Z0-9]{2,30}$")
PIN_REGEX = re.compile(r"^\d{4,6}$")
PHONE_REGEX = re.compile(r"^\+?[0-9]{10,15}$")


# ---------------------------------------------------------------------------
# Auth & User Identity
# ---------------------------------------------------------------------------

class UserRegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    phone: str = Field(..., min_length=10, max_length=16)
    password: str = Field(..., min_length=8, max_length=128)
    device_name: Optional[str] = Field(default="Primary Web Browser", max_length=120)
    device_fingerprint: Optional[str] = Field(default=None, max_length=128)

    @field_validator("phone")
    @classmethod
    def validate_phone(cls, v: str) -> str:
        cleaned = v.strip().replace(" ", "").replace("-", "")
        if not PHONE_REGEX.match(cleaned):
            raise ValueError("Phone number must be 10 to 15 digits (optional leading +).")
        return cleaned


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    device_name: Optional[str] = Field(default="Web Browser", max_length=120)
    device_fingerprint: Optional[str] = Field(default=None, max_length=128)


class UserProfileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    full_name: str
    email: str
    phone: str
    has_demo_pin: bool
    demo_pin_updated_at: Optional[datetime] = None
    is_active: bool
    is_frozen: bool = False
    role: str = "user"
    created_at: datetime


class UserProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    phone: Optional[str] = Field(default=None, min_length=10, max_length=16)

    @field_validator("phone")
    @classmethod
    def validate_phone(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        cleaned = v.strip().replace(" ", "").replace("-", "")
        if not PHONE_REGEX.match(cleaned):
            raise ValueError("Phone number must be 10 to 15 digits (optional leading +).")
        return cleaned


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: UserProfileResponse


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


# ---------------------------------------------------------------------------
# Demo Authorization PIN (Strictly separate from real banking UPI PIN)
# ---------------------------------------------------------------------------

class DemoPinSetRequest(BaseModel):
    pin: str = Field(..., description="4 to 6 digit Demo Authorization PIN (not a real UPI PIN)")
    current_password: Optional[str] = Field(default=None, max_length=128)

    @field_validator("pin")
    @classmethod
    def validate_pin(cls, v: str) -> str:
        if not PIN_REGEX.match(v):
            raise ValueError("Demo authorization PIN must be 4 to 6 numeric digits.")
        return v


class DemoPinVerifyRequest(BaseModel):
    pin: str = Field(..., min_length=4, max_length=6)

    @field_validator("pin")
    @classmethod
    def validate_pin(cls, v: str) -> str:
        if not PIN_REGEX.match(v):
            raise ValueError("Demo authorization PIN must be 4 to 6 numeric digits.")
        return v


class DemoPinStatusResponse(BaseModel):
    has_demo_pin: bool
    demo_pin_updated_at: Optional[datetime] = None
    disclaimer: str = (
        "Demo Authorization PIN is for KavachUPI simulation only. "
        "Never enter or store a real banking UPI PIN."
    )


class DemoPinVerifyResponse(BaseModel):
    verified: bool
    message: str


# ---------------------------------------------------------------------------
# Mock UPI Accounts
# ---------------------------------------------------------------------------

class MockUpiAccountCreateRequest(BaseModel):
    upi_id: str = Field(..., min_length=5, max_length=100)
    bank_name: str = Field(default="Kavach Demo Bank", min_length=2, max_length=100)
    initial_balance: Decimal = Field(default=Decimal("25000.00"), ge=0, le=Decimal("1000000.00"))
    is_primary: bool = False

    @field_validator("upi_id")
    @classmethod
    def validate_upi_id(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not UPI_REGEX.match(cleaned):
            raise ValueError("Invalid UPI ID format (e.g. username@kavachupi).")
        return cleaned


class MockUpiAccountResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    upi_id: str
    bank_name: str
    account_number_masked: str
    balance: Decimal
    is_primary: bool
    created_at: datetime


# ---------------------------------------------------------------------------
# Recipients
# ---------------------------------------------------------------------------

class RecipientCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    upi_id: str = Field(..., min_length=5, max_length=100)
    nickname: Optional[str] = Field(default=None, max_length=60)
    is_trusted: bool = False
    custom_limit: Optional[Decimal] = Field(default=None, gt=0, le=Decimal("500000.00"))
    notes: Optional[str] = Field(default=None, max_length=255)

    @field_validator("upi_id")
    @classmethod
    def validate_upi_id(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not UPI_REGEX.match(cleaned):
            raise ValueError("Invalid recipient UPI ID format.")
        return cleaned


class RecipientUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    upi_id: Optional[str] = Field(default=None, min_length=5, max_length=100)
    nickname: Optional[str] = Field(default=None, max_length=60)
    is_trusted: Optional[bool] = None
    custom_limit: Optional[Decimal] = Field(default=None, gt=0, le=Decimal("500000.00"))
    notes: Optional[str] = Field(default=None, max_length=255)

    @field_validator("upi_id")
    @classmethod
    def validate_upi_id(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        cleaned = v.strip().lower()
        if not UPI_REGEX.match(cleaned):
            raise ValueError("Invalid recipient UPI ID format.")
        return cleaned


class RecipientResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    upi_id: str
    nickname: Optional[str] = None
    is_trusted: bool
    trust_marked_at: Optional[datetime] = None
    custom_limit: Optional[Decimal] = None
    notes: Optional[str] = None
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Transaction Limits
# ---------------------------------------------------------------------------

class TransactionLimitUpdateRequest(BaseModel):
    daytime_limit: Decimal = Field(..., gt=0, le=Decimal("500000.00"))
    nighttime_limit: Decimal = Field(..., gt=0, le=Decimal("200000.00"))
    daily_limit: Optional[Decimal] = Field(default=None, gt=0, le=Decimal("1000000.00"))
    max_single_transaction: Decimal = Field(..., gt=0, le=Decimal("200000.00"))
    known_contact_limit: Optional[Decimal] = Field(default=None, gt=0, le=Decimal("500000.00"))
    unknown_contact_limit: Optional[Decimal] = Field(default=None, gt=0, le=Decimal("200000.00"))
    daytime_start_hour: int = Field(default=6, ge=0, le=23)
    daytime_end_hour: int = Field(default=22, ge=0, le=23)


class TransactionLimitResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    daytime_limit: Decimal
    nighttime_limit: Decimal
    daily_limit: Decimal
    max_single_transaction: Decimal
    known_contact_limit: Decimal
    unknown_contact_limit: Decimal
    daytime_start_hour: int
    daytime_end_hour: int
    updated_at: datetime


# ---------------------------------------------------------------------------
# Trusted Devices & Sessions
# ---------------------------------------------------------------------------

class TrustedDeviceCreateRequest(BaseModel):
    device_name: str = Field(..., min_length=2, max_length=120)
    device_fingerprint: Optional[str] = Field(default=None, max_length=128)
    device_type: str = Field(default="web", max_length=40)
    os_info: Optional[str] = Field(default=None, max_length=80)
    browser_info: Optional[str] = Field(default=None, max_length=80)
    is_trusted: bool = True


class TrustedDeviceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    device_name: str
    device_fingerprint: str
    device_type: str
    os_info: Optional[str] = None
    browser_info: Optional[str] = None
    ip_address: Optional[str] = None
    is_trusted: bool
    last_seen_at: datetime
    created_at: datetime


class UserSessionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    device_id: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    is_revoked: bool
    expires_at: datetime
    created_at: datetime


# ---------------------------------------------------------------------------
# Simulated Transactions & History
# ---------------------------------------------------------------------------

class SimulatedTransactionCreateRequest(BaseModel):
    recipient_upi_id: str = Field(..., min_length=5, max_length=100)
    recipient_name: Optional[str] = Field(default=None, max_length=120)
    amount: Decimal = Field(..., gt=0, le=Decimal("200000.00"))
    note: Optional[str] = Field(default=None, max_length=255)
    demo_pin: str = Field(..., min_length=4, max_length=6)
    sender_upi_id: Optional[str] = Field(default=None, max_length=100)

    @field_validator("recipient_upi_id")
    @classmethod
    def validate_recipient_upi(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not UPI_REGEX.match(cleaned):
            raise ValueError("Invalid recipient UPI ID format.")
        return cleaned

    @field_validator("demo_pin")
    @classmethod
    def validate_demo_pin(cls, v: str) -> str:
        if not PIN_REGEX.match(v):
            raise ValueError("Demo authorization PIN must be 4 to 6 numeric digits.")
        return v


class TransactionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    sender_upi_id: str
    recipient_id: Optional[str] = None
    recipient_upi_id: str
    recipient_name: str
    amount: Decimal
    note: Optional[str] = None
    status: str
    risk_score: Optional[Decimal] = None
    risk_flags: Optional[str] = None
    pin_verified: bool
    created_at: datetime


# ---------------------------------------------------------------------------
# Security Activity Logs & Dashboard Summary
# ---------------------------------------------------------------------------

class SecurityActivityLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    event_type: str
    description: str
    ip_address: Optional[str] = None
    device_info: Optional[str] = None
    status: str
    created_at: datetime


class DashboardSummaryResponse(BaseModel):
    user: UserProfileResponse
    primary_upi: Optional[MockUpiAccountResponse] = None
    upi_accounts_count: int
    total_balance: Decimal
    recipients_count: int
    trusted_recipients_count: int
    trusted_devices_count: int
    recent_transactions: List[TransactionResponse]
    limit_config: TransactionLimitResponse
    recent_activity: List[SecurityActivityLogResponse]


# ---------------------------------------------------------------------------
# Module 2: AI Behaviour Analysis Engine
# ---------------------------------------------------------------------------

class AnomalyDetail(BaseModel):
    code: str
    severity: str
    contribution: float
    explanation: str


class BehaviourProfileResponse(BaseModel):
    user_id: str
    transaction_count: int
    avg_amount: float
    median_amount: float
    std_amount: float
    daily_frequency: float
    weekly_frequency: float
    avg_interval_minutes: float
    median_interval_minutes: float
    top_recipients: List[dict]
    normal_hours: List[int]
    hour_distribution: dict
    common_amounts: List[dict]
    model_mode: str
    model_version: str
    profile_window_start: Optional[datetime] = None
    profile_window_end: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class TransactionAnalyzeRequest(BaseModel):
    transaction_id: Optional[str] = Field(default=None, max_length=36)
    recipient_upi_id: str = Field(..., min_length=5, max_length=100)
    recipient_name: Optional[str] = Field(default=None, max_length=120)
    amount: Decimal = Field(..., gt=0, le=Decimal("500000.00"))
    timestamp: Optional[datetime] = None

    @field_validator("recipient_upi_id")
    @classmethod
    def validate_recipient_upi(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not UPI_REGEX.match(cleaned):
            raise ValueError("Invalid recipient UPI ID format.")
        return cleaned


class RiskAssessmentResponse(BaseModel):
    id: str
    transaction_id: Optional[str] = None
    recipient_upi_id: str
    amount: float
    transaction_hour: int
    risk_score: float
    risk_category: str
    detection_mode: str
    ml_anomaly_flag: bool
    ml_raw_score: Optional[float] = None
    anomalies: List[AnomalyDetail]
    recommended_action: str
    features: dict
    history_count_used: Optional[int] = None
    note: str = (
        "Risk indicators highlight unusual behavioural deviations and do not guarantee "
        "detection of every fraudulent transaction."
    )
    created_at: datetime


class BehaviourBuildRequest(BaseModel):
    include_synthetic_if_empty: bool = False
    synthetic_count: int = Field(default=30, ge=12, le=200)


# ---------------------------------------------------------------------------
# Module 3: Intelligent Transaction Security
# ---------------------------------------------------------------------------

class VerifiedBillerResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    biller_name: str
    upi_id: str
    category: str
    max_auto_exempt_amount: Decimal
    is_active: bool
    verified_at: datetime


class SecuredTransactionInitiateRequest(BaseModel):
    recipient_upi_id: str = Field(..., min_length=5, max_length=100)
    recipient_name: Optional[str] = Field(default=None, max_length=120)
    amount: Decimal = Field(..., gt=0, le=Decimal("500000.00"))
    note: Optional[str] = Field(default=None, max_length=255)
    sender_upi_id: Optional[str] = Field(default=None, max_length=100)
    request_limit_override: bool = False
    timestamp: Optional[datetime] = None

    @field_validator("recipient_upi_id")
    @classmethod
    def validate_recipient_upi(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not UPI_REGEX.match(cleaned):
            raise ValueError("Invalid recipient UPI ID format.")
        return cleaned


class SecuredTransactionVerifyRequest(BaseModel):
    demo_pin: str = Field(..., min_length=4, max_length=6)
    confirm_high_risk: bool = False
    demo_otp: Optional[str] = Field(default=None, min_length=4, max_length=8)
    approve_limit_override: bool = False

    @field_validator("demo_pin")
    @classmethod
    def validate_demo_pin(cls, v: str) -> str:
        if not PIN_REGEX.match(v):
            raise ValueError("Demo authorization PIN must be 4 to 6 numeric digits.")
        return v


class TransactionStateAuditResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    from_state: Optional[str] = None
    to_state: str
    actor: str
    reason: str
    created_at: datetime


class SecuredTransactionResponse(BaseModel):
    id: str
    sender_upi_id: str
    recipient_upi_id: str
    recipient_name: str
    amount: float
    note: Optional[str] = None
    state: str
    risk_score: Optional[float] = None
    risk_category: Optional[str] = None
    risk_explanations: List[dict]
    velocity_flags: List[dict]
    is_verified_biller: bool
    requires_extra_confirmation: bool
    requires_otp: bool
    otp_verified: bool
    demo_pin_verified: bool
    user_confirmed: bool
    delay_until: Optional[datetime] = None
    delay_reason: Optional[str] = None
    hold_reason: Optional[str] = None
    limit_override_requested: bool
    limit_override_approved: bool
    demo_otp_preview: Optional[str] = None
    prototype_notice: str = (
        "PROTOTYPE NOTICE: Simulated holds and OTP checks are for demonstration only. "
        "KavachUPI never holds real bank funds and never collects real banking UPI PINs."
    )
    created_at: datetime
    updated_at: datetime
    audit_trail: List[TransactionStateAuditResponse] = []


class LimitIncreaseRequestCreate(BaseModel):
    requested_daytime_limit: Decimal = Field(..., gt=0, le=Decimal("500000.00"))
    requested_nighttime_limit: Decimal = Field(..., gt=0, le=Decimal("200000.00"))
    requested_max_single: Decimal = Field(..., gt=0, le=Decimal("200000.00"))
    confirmed_by_user: bool = False


class LimitIncreaseRequestResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    requested_daytime_limit: Decimal
    requested_nighttime_limit: Decimal
    requested_max_single: Decimal
    status: str
    confirmed_by_user: bool
    cooling_off_until: datetime
    created_at: datetime
    applied_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Module 4: Scam & Device Threat Detection
# ---------------------------------------------------------------------------

class ScamScanRequest(BaseModel):
    message: str = Field(..., min_length=3, max_length=2000)


class ScamCategoryMatch(BaseModel):
    category: str
    label: str
    explanation: str


class ScamScanResponse(BaseModel):
    scam_probability: float
    ml_probability: float
    rule_score: float
    risk_classification: str
    suspicious_phrases: List[str]
    detected_categories: List[ScamCategoryMatch]
    explanation: str
    recommended_action: str
    redacted_preview: str
    privacy_note: str = (
        "OTP/PIN-like numeric sequences are redacted and raw message content is not stored permanently."
    )


class DeviceThreatSignalUpdateRequest(BaseModel):
    on_active_call: Optional[bool] = None
    screen_sharing_active: Optional[bool] = None
    unexpected_otp_alert: Optional[bool] = None
    recent_scam_message_warning: Optional[bool] = None
    sideloaded_app_risk: Optional[bool] = None
    accessibility_abuse_risk: Optional[bool] = None
    sms_permission_risk: Optional[bool] = None
    remote_control_risk: Optional[bool] = None
    source: str = Field(default="web_manual_toggle", max_length=40)


class DeviceThreatSignalResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    on_active_call: bool
    screen_sharing_active: bool
    unexpected_otp_alert: bool
    recent_scam_message_warning: bool
    sideloaded_app_risk: bool
    accessibility_abuse_risk: bool
    sms_permission_risk: bool
    remote_control_risk: bool
    source: str
    active_risk_boost: float
    warnings: List[str]
    platform_limitations: str = (
        "Web browsers cannot inspect installed Android apps, detect phone calls, or read SMS. "
        "Use manual safety toggles on web or the optional Android integration layer with explicit permission."
    )
    updated_at: Optional[datetime] = None


class TrainingScenarioResponse(BaseModel):
    id: str
    sender: str
    channel: str
    message: str


class TrainingSubmissionRequest(BaseModel):
    scenario_id: str
    user_marked_suspicious: bool
    selected_indicators: List[str] = Field(default_factory=list)


class TrainingSubmissionResponse(BaseModel):
    scenario_id: str
    correct: bool
    actual_is_suspicious: bool
    score: int
    expected_indicators: List[str]
    explanation: str


# ---------------------------------------------------------------------------
# Module 5: Alerts, Recovery & Admin Dashboard
# ---------------------------------------------------------------------------

class SecurityAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    alert_type: str
    severity: str
    title: str
    message: str
    secured_transaction_id: Optional[str] = None
    is_read: bool
    can_cancel: bool
    created_at: datetime


class NotificationPreferenceRequest(BaseModel):
    in_app_enabled: bool = True
    email_enabled: bool = True
    sms_enabled: bool = False
    push_enabled: bool = True


class NotificationPreferenceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    in_app_enabled: bool
    email_enabled: bool
    sms_enabled: bool
    push_enabled: bool
    updated_at: Optional[datetime] = None


class FraudReportCreateRequest(BaseModel):
    transaction_ref_id: str = Field(..., min_length=2, max_length=64)
    recipient_upi_id: str = Field(..., min_length=5, max_length=100)
    recipient_name: str = Field(..., min_length=1, max_length=120)
    amount: Decimal = Field(..., gt=0, le=Decimal("1000000.00"))
    transaction_timestamp: datetime
    description: str = Field(..., min_length=5, max_length=1000)
    user_approved: bool = False


class FraudReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    transaction_ref_id: str
    recipient_upi_id: str
    recipient_name: str
    amount: float
    transaction_timestamp: datetime
    description: str
    status: str
    portal_url: str
    helpline: str
    user_approved: bool
    instructions: str = (
        "Call India's National Cybercrime Helpline 1930 immediately or submit this prepared draft "
        "at https://cybercrime.gov.in/. KavachUPI never auto-submits complaints without your approval "
        "and cannot reverse completed real UPI payments."
    )
    created_at: datetime


class AccountFreezeRequest(BaseModel):
    freeze: bool
    reason: Optional[str] = Field(default="User-initiated simulated security freeze", max_length=200)


class UserAnalyticsOverviewResponse(BaseModel):
    total_transactions: int
    safe_transactions: int
    suspicious_transactions: int
    flagged_amount: float
    unread_alerts: int
    is_frozen: bool
    risk_history: List[dict]
    daily_activity: List[dict]
    risk_distribution: dict
    amount_trends: List[dict]
    recent_alerts: List[SecurityAlertResponse]
    security_recommendations: List[str]


class AdminDashboardResponse(BaseModel):
    total_users: int
    total_transactions: int
    safe_transactions: int
    suspicious_transactions: int
    total_alerts: int
    total_reports: int
    risk_distribution: dict
    daily_activity: List[dict]
    alerts_over_time: List[dict]
    detection_metrics: dict
    suspicious_transactions_list: List[dict]
    fraud_reports: List[dict]
    audit_logs: List[dict]
