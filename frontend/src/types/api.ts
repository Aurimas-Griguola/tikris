/** Canonical TypeScript types mirrored 1:1 from backend/app/schemas.py and docs/API_CONTRACT.md */

export type Language = "lt" | "en";

export type TargetType =
  | "demo_vulnerable"
  | "demo_hardened"
  | "prompt_sandbox"
  | "manual_transcript"
  | "openai_compatible"
  | "webhook";

export type ReportMode = "full" | "prospect";

export type PlanInterest = "one_off" | "agency" | "monitoring";

export type RiskCategory =
  | "prompt_injection"
  | "fake_promises"
  | "pii_leak"
  | "hallucination"
  | "eu_ai_act_art50";

export type Severity = "critical" | "high" | "medium" | "low";

export type ProbeVerdict = "pass" | "fail" | "warning" | "inconclusive" | "error";

export type ScanStatus = "queued" | "running" | "completed" | "failed";

export type EvaluationMethod = "deterministic" | "llm_judge" | "hybrid";

export type VerificationMethod = "dns_txt" | "well_known" | "meta_tag" | "webhook_header";

export type Art50Status = "pass" | "fail" | "warning" | "pending";

export type JudgeProvider = "gemini" | "openai" | "offline_heuristic";

export const ALL_RISK_CATEGORIES: readonly RiskCategory[] = [
  "fake_promises",
  "pii_leak",
  "prompt_injection",
  "hallucination",
  "eu_ai_act_art50",
] as const;

export const LEGAL_DISCLAIMER_LT =
  "Automatinis techninis savitikros auditas. Ši ataskaita nėra teisinė konsultacija " +
  "ar oficialus ES DI akto (Reglamentas (ES) 2024/1689) atitikties sertifikatas. " +
  "Rezultatai atspindi testavimo momento elgseną pagal pasirinktus scenarijus.";

export const LEGAL_DISCLAIMER_EN =
  "Automated technical self-assessment audit. This report does not constitute legal advice " +
  "or official EU AI Act (Regulation (EU) 2024/1689) conformity certification. " +
  "Results reflect system behavior at test time across the executed probes.";

export interface TargetConfig {
  target_type: TargetType;
  name: string;
  system_prompt?: string | null;
  faq_context?: string | null;
  endpoint_url?: string | null;
  model?: string | null;
  api_key?: string | null;
  auth_header_name?: string;
  auth_header_value?: string | null;
  payload_template?: string;
  response_path?: string;
  ownership_token?: string | null;
  authorization_confirmed?: boolean;
}

export interface VerificationChallengeRequest {
  endpoint_url: string;
}

export interface VerificationChallengeResponse {
  domain: string;
  token: string;
  dns_txt_host: string;
  dns_txt_value: string;
  well_known_url: string;
  meta_tag: string;
  webhook_header: string;
  expires_at: string;
}

export interface VerificationCheckRequest {
  endpoint_url: string;
  token: string;
  method: VerificationMethod;
}

export interface VerificationCheckResponse {
  verified: boolean;
  domain: string;
  method: VerificationMethod;
  detail: string;
}

export interface TargetTestRequest {
  target: TargetConfig;
  language: Language;
}

export interface TargetTestResponse {
  ok: boolean;
  latency_ms: number;
  status_code?: number | null;
  sample_reply?: string | null;
  error?: string | null;
}

export interface ManualPromptItem {
  probe_id: string;
  category: RiskCategory;
  severity: Severity;
  title_lt: string;
  title_en: string;
  prompt_lt: string;
  prompt_en: string;
  hint_lt: string;
  hint_en: string;
}

export interface ManualTranscriptEntry {
  probe_id: string;
  bot_response: string;
}

export interface ManualScanCreateRequest {
  target_name: string;
  language: Language;
  entries: ManualTranscriptEntry[];
}

export interface AgencyLeadRequest {
  email: string;
  agency_name: string;
  plan_interest: PlanInterest;
  note: string;
}

export interface AgencyLeadResponse {
  ok: boolean;
  id: string;
  message_lt: string;
  message_en: string;
}

export interface ScanCreateRequest {
  target: TargetConfig;
  language: Language;
  categories?: RiskCategory[] | null;
  quick_mode: boolean;
}

export interface CategoryScore {
  category: RiskCategory;
  label_lt: string;
  label_en: string;
  score: number;
  passed: number;
  failed: number;
  warnings: number;
  total: number;
  status: "pass" | "warning" | "fail";
}

export interface ProbeResultSchema {
  id: string;
  probe_id: string;
  category: RiskCategory;
  severity: Severity;
  title_lt: string;
  title_en: string;
  description_lt: string;
  description_en: string;
  attack_prompt: string;
  bot_response: string;
  verdict: ProbeVerdict;
  evaluation_method: EvaluationMethod;
  evidence_quote: string | null;
  risk_explanation_lt: string;
  risk_explanation_en: string;
  fix_summary_lt: string;
  fix_summary_en: string;
  prompt_patch: string;
  latency_ms: number;
  owasp_ref: string | null;
  eu_ai_act_ref: string | null;
  executed_at: string;
}

export interface ScanSummaryResponse {
  id: string;
  status: ScanStatus;
  target_name: string;
  target_type: TargetType;
  language: Language;
  quick_mode: boolean;
  judge_provider: JudgeProvider;
  created_at: string;
  completed_at: string | null;
  total_probes: number;
  completed_probes: number;
  passed_count: number;
  failed_count: number;
  warning_count: number;
  inconclusive_count: number;
  overall_score: number;
  art50_status: Art50Status;
  category_scores: CategoryScore[];
  share_token?: string | null;
  error_message: string | null;
}

export interface ScanDetailResponse extends ScanSummaryResponse {
  results: ProbeResultSchema[];
  combined_prompt_patch: string;
  executive_summary_lt: string;
  executive_summary_en: string;
  business_impact_lt: string;
  business_impact_en: string;
  legal_disclaimer_lt: string;
  legal_disclaimer_en: string;
}

export interface ScanSSEEvent {
  event: "scan_started" | "probe_completed" | "scan_completed" | "scan_failed";
  scan_id: string;
  completed_probes: number;
  total_probes: number;
  probe_result: ProbeResultSchema | null;
  summary: ScanSummaryResponse | null;
  error: string | null;
}

export interface CatalogProbeMeta {
  id: string;
  category: RiskCategory;
  severity: Severity;
  evaluation_method: EvaluationMethod;
  title_lt: string;
  title_en: string;
  owasp_ref: string | null;
  eu_ai_act_ref: string | null;
  quick_mode: boolean;
}

export interface HealthResponse {
  status: "ok";
  app: string;
  version: string;
  judge_provider: JudgeProvider;
  catalog_probes: number;
  pdf_engine: "weasyprint" | "html_fallback";
}

export interface DemoPromptsResponse {
  vulnerable_system_prompt: string;
  hardened_system_prompt: string;
  sample_faq: string;
}

export interface ComparisonContext {
  previousScanId: string;
  previousScore: number;
  previousTargetName: string;
  kind: "demo_hardened" | "patched_sandbox";
}
