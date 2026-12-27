"""Pydantic v2 schemas for `/api/scam-detection/*` endpoints."""

from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class ScamAnalyzeRequest(BaseModel):
    message: str = Field(
        ...,
        min_length=1,
        max_length=2500,
        description="SMS, WhatsApp, or suspicious payment request text to analyse.",
    )
    channel: Literal["sms", "whatsapp", "payment_request", "other"] = Field(
        default="sms",
        description="Optional message source channel.",
    )


class RuleMatchDetail(BaseModel):
    category: str
    label: str
    severity: str
    matched_phrases: List[str]
    explanation: str


class ScamAnalyzeResponse(BaseModel):
    classification: Literal["SCAM", "LEGITIMATE", "UNCERTAIN"]
    raw_model_label: Literal["SCAM", "LEGITIMATE"]
    scam_probability: float
    scam_probability_percent: float
    legitimate_probability: float
    confidence_score: float
    confidence_percent: float
    probability_calibration_note: str
    decision_threshold: float
    risk_level: Literal["Low", "Medium", "High", "Critical"]
    suspicious_phrases: List[str]
    contextual_rule_matches: List[RuleMatchDetail]
    explanation: str
    recommended_action: str
    redacted_preview: str
    threat_indicators_emitted: List[str]
    auto_block_payment: bool = False
    model_name: str
    framework: str
    token_count: int
    inference_latency_ms: float
    privacy_note: str = (
        "Sensitive numeric codes (OTP/PIN-like digits) are redacted. "
        "Raw message contents are not logged or stored permanently."
    )


class ScamHealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_name: str
    framework: str
    model_file: str
    tokenizer_file: str
    max_tokens: int
    decision_threshold: float
    supported_languages_claimed: List[str]
    load_time_ms: Optional[float] = None
    load_error: Optional[str] = None


class ScamHistoryItemResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scam_probability: float
    risk_classification: str
    detected_categories: List[str]
    recommended_action: str
    created_at: datetime
