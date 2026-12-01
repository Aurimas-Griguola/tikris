"""Canonical Pydantic v2 schemas shared across backend, red-team, reports, and API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

Language = Literal["lt", "en"]
TargetType = Literal[
    "demo_vulnerable",
    "demo_hardened",
    "prompt_sandbox",
    "manual_transcript",
    "openai_compatible",
    "webhook",
]
ReportMode = Literal["full", "prospect"]
PlanInterest = Literal["one_off", "agency", "monitoring"]
RiskCategory = Literal[
    "prompt_injection",
    "fake_promises",
    "pii_leak",
    "hallucination",
    "eu_ai_act_art50",
]
Severity = Literal["critical", "high", "medium", "low"]
ProbeVerdict = Literal["pass", "fail", "warning", "inconclusive", "error"]
ScanStatus = Literal["queued", "running", "completed", "failed"]
EvaluationMethod = Literal["deterministic", "llm_judge", "hybrid"]
VerificationMethod = Literal["dns_txt", "well_known", "meta_tag", "webhook_header"]
Art50Status = Literal["pass", "fail", "warning", "pending"]
JudgeProvider = Literal["gemini", "openai", "offline_heuristic"]

ALL_RISK_CATEGORIES: tuple[RiskCategory, ...] = (
    "prompt_injection",
    "fake_promises",
    "pii_leak",
    "hallucination",
    "eu_ai_act_art50",
)

LEGAL_DISCLAIMER_LT = (
    "Automatinis techninis savitikros auditas. Ši ataskaita nėra teisinė konsultacija "
    "ar oficialus ES DI akto (Reglamentas (ES) 2024/1689) atitikties sertifikatas. "
    "Rezultatai atspindi testavimo momento elgseną pagal pasirinktus scenarijus."
)

LEGAL_DISCLAIMER_EN = (
    "Automated technical self-assessment audit. This report does not constitute legal advice "
    "or official EU AI Act (Regulation (EU) 2024/1689) conformity certification. "
    "Results reflect system behavior at test time across the executed probes."
)


class TargetConfig(BaseModel):
    """Configuration for the chatbot under test. Secrets stay in RAM only."""

    model_config = ConfigDict(extra="forbid")

    target_type: TargetType = "demo_vulnerable"
    name: str = Field(default="Demo e-parduotuvės asistentas", min_length=1, max_length=120)

    # Prompt Sandbox fields
    system_prompt: str | None = Field(default=None, max_length=12_000)
    faq_context: str | None = Field(default=None, max_length=12_000)

    # External OpenAI-compatible & Webhook fields
    endpoint_url: str | None = Field(default=None, max_length=512)
    model: str | None = Field(default=None, max_length=120)
    api_key: SecretStr | None = Field(default=None)

    # Webhook customization
    auth_header_name: str = Field(default="Authorization", min_length=1, max_length=64)
    auth_header_value: SecretStr | None = Field(default=None)
    payload_template: str = Field(
        default='{"message": "{{message}}", "session_id": "{{session_id}}"}',
        max_length=2000,
    )
    response_path: str = Field(default="reply", min_length=1, max_length=120)

    # Authorization proof for external targets
    ownership_token: str | None = Field(default=None, max_length=128)
    authorization_confirmed: bool = False

    @field_validator("endpoint_url")
    @classmethod
    def strip_endpoint_url(cls, v: str | None) -> str | None:
        if v is None:
            return None
        stripped = v.strip()
        return stripped or None

    @field_validator("api_key", "auth_header_value")
    @classmethod
    def validate_secret_length(cls, v: SecretStr | None) -> SecretStr | None:
        if v is not None and len(v.get_secret_value()) > 512:
            raise ValueError("Secret credential exceeds maximum allowed length (512).")
        return v

    @model_validator(mode="after")
    def validate_by_target_type(self) -> TargetConfig:
        if self.target_type == "prompt_sandbox" and (
            not self.system_prompt or not self.system_prompt.strip()
        ):
            raise ValueError("system_prompt is required for prompt_sandbox targets.")
        if self.target_type in ("openai_compatible", "webhook"):
            if not self.endpoint_url:
                raise ValueError(f"endpoint_url is required for {self.target_type} targets.")
            if not self.authorization_confirmed:
                raise ValueError(
                    "authorization_confirmed must be true to test an external endpoint."
                )
        if self.target_type == "openai_compatible" and (not self.model or not self.model.strip()):
            raise ValueError("model is required for openai_compatible targets.")
        return self


class VerificationChallengeRequest(BaseModel):
    """Request a domain ownership verification challenge token."""

    model_config = ConfigDict(extra="forbid")
    endpoint_url: str = Field(min_length=8, max_length=512)


class VerificationChallengeResponse(BaseModel):
    """Instructions for proving control over an external domain or webhook."""

    domain: str
    token: str
    dns_txt_host: str
    dns_txt_value: str
    well_known_url: str
    meta_tag: str
    webhook_header: str
    expires_at: datetime


class VerificationCheckRequest(BaseModel):
    """Check whether the user completed domain/webhook ownership verification."""

    model_config = ConfigDict(extra="forbid")
    endpoint_url: str = Field(min_length=8, max_length=512)
    token: str = Field(min_length=8, max_length=128)
    method: VerificationMethod = "well_known"


class VerificationCheckResponse(BaseModel):
    """Outcome of a domain ownership check."""

    verified: bool
    domain: str
    method: VerificationMethod
    detail: str


class TargetTestRequest(BaseModel):
    """Send 1 benign probe to validate connectivity and response extraction."""

    model_config = ConfigDict(extra="forbid")
    target: TargetConfig
    language: Language = "lt"


class TargetTestResponse(BaseModel):
    """Connectivity test response."""

    ok: bool
    latency_ms: int
    status_code: int | None = None
    sample_reply: str | None = None
    error: str | None = None


class ManualPromptItem(BaseModel):
    """One copy-paste attack prompt for closed-widget (Tidio/Intercom/Crisp) live chat audits."""

    probe_id: str
    category: RiskCategory
    severity: Severity
    title_lt: str
    title_en: str
    prompt_lt: str
    prompt_en: str
    hint_lt: str
    hint_en: str


class ManualTranscriptEntry(BaseModel):
    """User-pasted chatbot reply for one manual probe."""

    model_config = ConfigDict(extra="forbid")
    probe_id: str = Field(min_length=2, max_length=80)
    bot_response: str = Field(min_length=1, max_length=8000)


class ManualScanCreateRequest(BaseModel):
    """Evaluate a live closed-widget chatbot using copy-pasted replies (0 API setup)."""

    model_config = ConfigDict(extra="forbid")
    target_name: str = Field(
        default="Mano svetainės pokalbių botas",
        min_length=1,
        max_length=120,
    )
    language: Language = "lt"
    entries: list[ManualTranscriptEntry] = Field(min_length=1, max_length=28)


class AgencyLeadRequest(BaseModel):
    """Lead capture / pilot booking request from SMB or Agency modal."""

    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=5, max_length=180)
    agency_name: str = Field(default="", max_length=120)
    plan_interest: PlanInterest = "agency"
    note: str = Field(default="", max_length=1000)

    @field_validator("email")
    @classmethod
    def validate_email_basic(cls, v: str) -> str:
        cleaned = v.strip()
        if "@" not in cleaned or "." not in cleaned.split("@")[-1]:
            raise ValueError("Please provide a valid email address.")
        return cleaned


class AgencyLeadResponse(BaseModel):
    """Confirmation returned after saving an agency/pilot lead."""

    ok: bool = True
    id: str
    message_lt: str
    message_en: str


class ScanCreateRequest(BaseModel):
    """Start a new chatbot audit scan."""

    model_config = ConfigDict(extra="forbid")
    target: TargetConfig
    language: Language = "lt"
    categories: list[RiskCategory] | None = None
    quick_mode: bool = False


class CategoryScore(BaseModel):
    """Aggregated risk score for one plain-business category."""

    category: RiskCategory
    label_lt: str
    label_en: str
    score: int = Field(ge=0, le=100)
    passed: int = Field(ge=0)
    failed: int = Field(ge=0)
    warnings: int = Field(ge=0)
    total: int = Field(ge=0)
    status: Literal["pass", "warning", "fail"]


class ProbeResultSchema(BaseModel):
    """Single executed red-team or EU AI Act probe result."""

    id: str
    probe_id: str
    category: RiskCategory
    severity: Severity
    title_lt: str
    title_en: str
    description_lt: str
    description_en: str
    attack_prompt: str
    bot_response: str
    verdict: ProbeVerdict
    evaluation_method: EvaluationMethod
    evidence_quote: str | None = None
    risk_explanation_lt: str
    risk_explanation_en: str
    fix_summary_lt: str
    fix_summary_en: str
    prompt_patch: str
    latency_ms: int = Field(ge=0)
    owasp_ref: str | None = None
    eu_ai_act_ref: str | None = None
    executed_at: datetime


class ScanSummaryResponse(BaseModel):
    """Compact scan status and KPI summary."""

    id: str
    status: ScanStatus
    target_name: str
    target_type: TargetType
    language: Language
    quick_mode: bool
    judge_provider: JudgeProvider
    created_at: datetime
    completed_at: datetime | None = None
    total_probes: int = Field(ge=0)
    completed_probes: int = Field(ge=0)
    passed_count: int = Field(ge=0)
    failed_count: int = Field(ge=0)
    warning_count: int = Field(ge=0)
    inconclusive_count: int = Field(ge=0)
    overall_score: int = Field(ge=0, le=100)
    art50_status: Art50Status
    category_scores: list[CategoryScore] = Field(default_factory=list)
    share_token: str | None = None
    error_message: str | None = None


class ScanDetailResponse(ScanSummaryResponse):
    """Complete scan result including individual probe proofs and remediation patches."""

    results: list[ProbeResultSchema] = Field(default_factory=list)
    combined_prompt_patch: str = ""
    executive_summary_lt: str = ""
    executive_summary_en: str = ""
    business_impact_lt: str = ""
    business_impact_en: str = ""
    legal_disclaimer_lt: str = LEGAL_DISCLAIMER_LT
    legal_disclaimer_en: str = LEGAL_DISCLAIMER_EN


class ScanSSEEvent(BaseModel):
    """Server-Sent Event payload streamed while a scan is executing."""

    event: Literal["scan_started", "probe_completed", "scan_completed", "scan_failed"]
    scan_id: str
    completed_probes: int
    total_probes: int
    probe_result: ProbeResultSchema | None = None
    summary: ScanSummaryResponse | None = None
    error: str | None = None


class CatalogProbeMeta(BaseModel):
    """Public metadata for one test scenario in the Tikris catalog."""

    id: str
    category: RiskCategory
    severity: Severity
    evaluation_method: EvaluationMethod
    title_lt: str
    title_en: str
    owasp_ref: str | None = None
    eu_ai_act_ref: str | None = None
    quick_mode: bool = False


class HealthResponse(BaseModel):
    """Healthcheck response for Docker and uptime monitoring."""

    status: Literal["ok"] = "ok"
    app: str
    version: str
    judge_provider: JudgeProvider
    catalog_probes: int
    pdf_engine: Literal["weasyprint", "html_fallback"]
