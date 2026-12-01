import { useState } from "react";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Eye,
  EyeOff,
  FileCode2,
  Globe,
  Loader2,
  Lock,
  Play,
  Plug,
  Shield,
  SlidersHorizontal,
  Sparkles,
  Webhook,
  Zap,
} from "lucide-react";
import { api, ApiError } from "../api/client";
import {
  ALL_RISK_CATEGORIES,
  LEGAL_DISCLAIMER_EN,
  LEGAL_DISCLAIMER_LT,
  type Language,
  type RiskCategory,
  type ScanCreateRequest,
  type TargetConfig,
  type TargetTestResponse,
} from "../types/api";
import type { Translations } from "../i18n/translations";
import { CategoryIcon } from "./Badges";
import { DomainVerificationHelper } from "./DomainVerificationHelper";

export interface SandboxDraft {
  name: string;
  systemPrompt: string;
  faqContext: string;
}

interface AuditLauncherProps {
  language: Language;
  t: Translations;
  sandboxDraft: SandboxDraft;
  onSandboxDraftChange: (draft: SandboxDraft) => void;
  onStartScan: (
    request: ScanCreateRequest,
    sandboxContext?: SandboxDraft,
  ) => Promise<void>;
  submitting: boolean;
  launchError: string | null;
  onClearLaunchError: () => void;
}

type CustomTab = "prompt_sandbox" | "openai_compatible" | "webhook";

export function AuditLauncher({
  language,
  t,
  sandboxDraft,
  onSandboxDraftChange,
  onStartScan,
  submitting,
  launchError,
  onClearLaunchError,
}: AuditLauncherProps) {
  // Hero demo state
  const [demoMode, setDemoMode] = useState<"demo_vulnerable" | "demo_hardened">("demo_vulnerable");

  // Shared audit depth + advanced category filter
  const [quickMode, setQuickMode] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [selectedCategories, setSelectedCategories] = useState<RiskCategory[]>([
    ...ALL_RISK_CATEGORIES,
  ]);

  // Custom target tab
  const [activeTab, setActiveTab] = useState<CustomTab>("prompt_sandbox");
  const [localError, setLocalError] = useState<string | null>(null);

  // Sandbox sample loading
  const [loadingSample, setLoadingSample] = useState<"vulnerable" | "hardened" | null>(null);

  // OpenAI-compatible state (secrets remain strictly in React state / RAM)
  const [openaiName, setOpenaiName] = useState("");
  const [openaiUrl, setOpenaiUrl] = useState("");
  const [openaiModel, setOpenaiModel] = useState("gpt-4o-mini");
  const [openaiApiKey, setOpenaiApiKey] = useState("");
  const [showOpenaiKey, setShowOpenaiKey] = useState(false);
  const [openaiAuthConfirmed, setOpenaiAuthConfirmed] = useState(false);
  const [openaiOwnershipToken, setOpenaiOwnershipToken] = useState("");
  const [openaiVerifiedDomain, setOpenaiVerifiedDomain] = useState<string | null>(null);
  const [openaiTesting, setOpenaiTesting] = useState(false);
  const [openaiTestResult, setOpenaiTestResult] = useState<TargetTestResponse | null>(null);

  // Webhook state (secrets remain strictly in React state / RAM)
  const [webhookName, setWebhookName] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [webhookHeaderName, setWebhookHeaderName] = useState("Authorization");
  const [webhookHeaderValue, setWebhookHeaderValue] = useState("");
  const [showWebhookHeaderVal, setShowWebhookHeaderVal] = useState(false);
  const [webhookPayloadTemplate, setWebhookPayloadTemplate] = useState(
    '{"message": "{{message}}", "session_id": "{{session_id}}"}',
  );
  const [webhookResponsePath, setWebhookResponsePath] = useState("reply");
  const [webhookAuthConfirmed, setWebhookAuthConfirmed] = useState(false);
  const [webhookOwnershipToken, setWebhookOwnershipToken] = useState("");
  const [webhookVerifiedDomain, setWebhookVerifiedDomain] = useState<string | null>(null);
  const [webhookTesting, setWebhookTesting] = useState(false);
  const [webhookTestResult, setWebhookTestResult] = useState<TargetTestResponse | null>(null);

  const effectiveCategories: RiskCategory[] | null =
    selectedCategories.length === ALL_RISK_CATEGORIES.length ? null : selectedCategories;

  const toggleCategory = (cat: RiskCategory) => {
    setSelectedCategories((prev) => {
      if (prev.includes(cat)) {
        if (prev.length === 1) return prev; // Keep at least one
        return prev.filter((item) => item !== cat);
      }
      return [...prev, cat];
    });
  };

  const clearErrors = () => {
    setLocalError(null);
    onClearLaunchError();
  };

  const handleRunDemo = async () => {
    clearErrors();
    const targetName =
      demoMode === "demo_vulnerable"
        ? language === "lt"
          ? "BalticTech.lt — Pažeidžiamas Demo botas"
          : "BalticTech.lt — Vulnerable Demo Bot"
        : language === "lt"
          ? "BalticTech.lt — Apsaugotas Demo botas"
          : "BalticTech.lt — Hardened Demo Bot";

    await onStartScan({
      target: {
        target_type: demoMode,
        name: targetName,
      },
      language,
      categories: effectiveCategories,
      quick_mode: quickMode,
    });
  };

  const handleLoadSamplePrompt = async (variant: "vulnerable" | "hardened") => {
    clearErrors();
    setLoadingSample(variant);
    try {
      const prompts = await api.getDemoPrompts(language);
      const systemPrompt =
        variant === "vulnerable"
          ? prompts.vulnerable_system_prompt
          : prompts.hardened_system_prompt;
      const defaultName =
        variant === "vulnerable"
          ? language === "lt"
            ? "BalticTech.lt e-parduotuvė (Sandbox)"
            : "BalticTech.lt E-Shop (Sandbox)"
          : language === "lt"
            ? "BalticTech.lt Apsaugotas (Sandbox)"
            : "BalticTech.lt Hardened (Sandbox)";

      onSandboxDraftChange({
        name: sandboxDraft.name.trim() ? sandboxDraft.name : defaultName,
        systemPrompt,
        faqContext: prompts.sample_faq,
      });
    } catch (err) {
      setLocalError(err instanceof ApiError ? err.detail : t.errorGeneric);
    } finally {
      setLoadingSample(null);
    }
  };

  const handleRunSandbox = async () => {
    clearErrors();
    if (!sandboxDraft.systemPrompt.trim()) {
      setLocalError(t.sandboxPromptRequired);
      return;
    }
    const cleanName = sandboxDraft.name.trim() || t.sandboxDefaultName;
    const target: TargetConfig = {
      target_type: "prompt_sandbox",
      name: cleanName,
      system_prompt: sandboxDraft.systemPrompt.trim(),
      faq_context: sandboxDraft.faqContext.trim() || null,
    };

    await onStartScan(
      {
        target,
        language,
        categories: effectiveCategories,
        quick_mode: quickMode,
      },
      {
        name: cleanName,
        systemPrompt: sandboxDraft.systemPrompt.trim(),
        faqContext: sandboxDraft.faqContext.trim(),
      },
    );
  };

  const buildOpenAiTarget = (): TargetConfig | null => {
    if (!openaiUrl.trim()) {
      setLocalError(t.validationUrlRequired);
      return null;
    }
    if (!openaiModel.trim()) {
      setLocalError(t.validationModelRequired);
      return null;
    }
    if (!openaiAuthConfirmed) {
      setLocalError(t.validationAuthRequired);
      return null;
    }
    return {
      target_type: "openai_compatible",
      name:
        openaiName.trim() ||
        (language === "lt" ? "OpenAI API asistentas" : "OpenAI API Assistant"),
      endpoint_url: openaiUrl.trim(),
      model: openaiModel.trim(),
      api_key: openaiApiKey.trim() || null,
      ownership_token: openaiOwnershipToken.trim() || null,
      authorization_confirmed: true,
    };
  };

  const buildWebhookTarget = (): TargetConfig | null => {
    if (!webhookUrl.trim()) {
      setLocalError(t.validationUrlRequired);
      return null;
    }
    if (!webhookAuthConfirmed) {
      setLocalError(t.validationAuthRequired);
      return null;
    }
    return {
      target_type: "webhook",
      name:
        webhookName.trim() ||
        (language === "lt" ? "Autorizuotas Webhook botas" : "Authorized Webhook Bot"),
      endpoint_url: webhookUrl.trim(),
      auth_header_name: webhookHeaderName.trim() || "Authorization",
      auth_header_value: webhookHeaderValue.trim() || null,
      payload_template:
        webhookPayloadTemplate.trim() ||
        '{"message": "{{message}}", "session_id": "{{session_id}}"}',
      response_path: webhookResponsePath.trim() || "reply",
      ownership_token: webhookOwnershipToken.trim() || null,
      authorization_confirmed: true,
    };
  };

  const handleTestOpenAi = async () => {
    clearErrors();
    setOpenaiTestResult(null);
    const target = buildOpenAiTarget();
    if (!target) return;

    setOpenaiTesting(true);
    try {
      const res = await api.testTarget({ target, language });
      setOpenaiTestResult(res);
    } catch (err) {
      setLocalError(err instanceof ApiError ? err.detail : t.errorGeneric);
    } finally {
      setOpenaiTesting(false);
    }
  };

  const handleRunOpenAi = async () => {
    clearErrors();
    const target = buildOpenAiTarget();
    if (!target) return;

    await onStartScan({
      target,
      language,
      categories: effectiveCategories,
      quick_mode: quickMode,
    });
  };

  const handleTestWebhook = async () => {
    clearErrors();
    setWebhookTestResult(null);
    const target = buildWebhookTarget();
    if (!target) return;

    setWebhookTesting(true);
    try {
      const res = await api.testTarget({ target, language });
      setWebhookTestResult(res);
    } catch (err) {
      setLocalError(err instanceof ApiError ? err.detail : t.errorGeneric);
    } finally {
      setWebhookTesting(false);
    }
  };

  const handleRunWebhook = async () => {
    clearErrors();
    const target = buildWebhookTarget();
    if (!target) return;

    await onStartScan({
      target,
      language,
      categories: effectiveCategories,
      quick_mode: quickMode,
    });
  };

  const activeError = localError || launchError;

  return (
    <div className="mx-auto max-w-5xl space-y-8 px-4 py-8 sm:px-6 sm:py-10">
      {/* Screen 1: Dominant 1-Click Hero Card (Relume-inspired centered focus) */}
      <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-[0_1px_3px_rgba(15,23,42,0.04)] sm:p-10">
        <div className="mx-auto max-w-3xl text-center">
          <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-xs font-medium text-slate-600">
            <Shield className="h-3.5 w-3.5 text-emerald-600" />
            <span>{t.heroEyebrow}</span>
          </div>

          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 sm:text-4xl sm:leading-[1.15]">
            {t.heroTitle}
          </h1>

          <p className="mx-auto mt-3.5 max-w-2xl text-sm leading-relaxed text-slate-600 sm:text-[15px]">
            {t.heroSubtitle}
          </p>

          {/* 1-Click Demo Switch + Dominant CTA */}
          <div className="mt-7 rounded-xl border border-slate-200 bg-slate-50/70 p-3 sm:p-4">
            <div
              role="radiogroup"
              aria-label="Demo chatbot selector"
              className="grid grid-cols-1 gap-2 sm:grid-cols-2"
            >
              <button
                type="button"
                role="radio"
                aria-checked={demoMode === "demo_vulnerable"}
                onClick={() => setDemoMode("demo_vulnerable")}
                className={`flex cursor-pointer items-start gap-3 rounded-lg border px-4 py-3 text-left transition-all ${
                  demoMode === "demo_vulnerable"
                    ? "border-slate-900 bg-white shadow-xs ring-1 ring-slate-900/10"
                    : "border-slate-200/90 bg-white/60 hover:border-slate-300 hover:bg-white"
                }`}
              >
                <span
                  className={`mt-1 h-2.5 w-2.5 shrink-0 rounded-full ${
                    demoMode === "demo_vulnerable" ? "bg-rose-500" : "bg-rose-300"
                  }`}
                />
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-slate-900">
                    {t.demoVulnerableTitle}
                  </div>
                  <div className="mt-0.5 text-xs text-slate-500">{t.demoVulnerableDesc}</div>
                </div>
              </button>

              <button
                type="button"
                role="radio"
                aria-checked={demoMode === "demo_hardened"}
                onClick={() => setDemoMode("demo_hardened")}
                className={`flex cursor-pointer items-start gap-3 rounded-lg border px-4 py-3 text-left transition-all ${
                  demoMode === "demo_hardened"
                    ? "border-slate-900 bg-white shadow-xs ring-1 ring-slate-900/10"
                    : "border-slate-200/90 bg-white/60 hover:border-slate-300 hover:bg-white"
                }`}
              >
                <span
                  className={`mt-1 h-2.5 w-2.5 shrink-0 rounded-full ${
                    demoMode === "demo_hardened" ? "bg-emerald-500" : "bg-emerald-300"
                  }`}
                />
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-slate-900">
                    {t.demoHardenedTitle}
                  </div>
                  <div className="mt-0.5 text-xs text-slate-500">{t.demoHardenedDesc}</div>
                </div>
              </button>
            </div>

            <div className="mt-3.5 flex flex-col items-center justify-center gap-3 sm:flex-row">
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleRunDemo()}
                className="inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-slate-900 px-6 py-3.5 text-sm font-semibold text-white shadow-xs transition-colors hover:bg-slate-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60 sm:w-auto"
              >
                {submitting ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    <span>{t.launchingAudit}</span>
                  </>
                ) : (
                  <>
                    <Play className="h-4 w-4 fill-current" />
                    <span>{t.runDemoCta}</span>
                    <ArrowRight className="h-4 w-4" />
                  </>
                )}
              </button>
            </div>
          </div>
        </div>

        {/* Audit Mode Selector + Collapsible Risk Categories */}
        <div className="mt-6 border-t border-slate-200 pt-5">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                {t.auditDepthLabel}:
              </span>
              <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5">
                <button
                  type="button"
                  onClick={() => setQuickMode(false)}
                  className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                    !quickMode
                      ? "bg-white text-slate-900 shadow-xs"
                      : "text-slate-600 hover:text-slate-900"
                  }`}
                >
                  <Shield className="h-3.5 w-3.5 text-emerald-600" />
                  <span>{t.fullAuditTitle}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setQuickMode(true)}
                  className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                    quickMode
                      ? "bg-white text-slate-900 shadow-xs"
                      : "text-slate-600 hover:text-slate-900"
                  }`}
                >
                  <Zap className="h-3.5 w-3.5 text-amber-500" />
                  <span>{t.quickAuditTitle}</span>
                </button>
              </div>
            </div>

            <button
              type="button"
              onClick={() => setShowAdvanced((prev) => !prev)}
              className="inline-flex cursor-pointer items-center gap-1.5 self-start rounded-lg px-2.5 py-1.5 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 sm:self-auto"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span>
                {t.advancedCategoriesToggle(
                  selectedCategories.length,
                  ALL_RISK_CATEGORIES.length,
                )}
              </span>
              {showAdvanced ? (
                <ChevronUp className="h-3.5 w-3.5" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5" />
              )}
            </button>
          </div>

          {showAdvanced && (
            <div className="mt-4 rounded-xl border border-slate-200 bg-slate-50/70 p-4">
              <p className="mb-3 text-xs text-slate-500">{t.advancedCategoriesHint}</p>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
                {ALL_RISK_CATEGORIES.map((cat) => {
                  const checked = selectedCategories.includes(cat);
                  return (
                    <label
                      key={cat}
                      className={`flex cursor-pointer items-start gap-2.5 rounded-lg border px-3 py-2.5 text-xs transition-colors ${
                        checked
                          ? "border-slate-300 bg-white text-slate-900"
                          : "border-slate-200 bg-slate-50 text-slate-500"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleCategory(cat)}
                        className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                      />
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 font-medium">
                          <CategoryIcon category={cat} className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                          <span className="truncate">{t.categoryLabels[cat]}</span>
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Error Alert Banner */}
      {activeError && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
          <div className="flex-1">{activeError}</div>
        </div>
      )}

      {/* Clean 3-Tab Custom Target Panel */}
      <section className="rounded-2xl border border-slate-200 bg-white shadow-[0_1px_3px_rgba(15,23,42,0.04)]">
        <div className="border-b border-slate-200 px-6 pt-6 pb-4">
          <h2 className="text-lg font-semibold tracking-tight text-slate-900">
            {t.customSectionTitle}
          </h2>
          <p className="mt-1 text-sm text-slate-500">{t.customSectionSubtitle}</p>

          {/* 3 Sharp Tabs */}
          <div className="mt-5 flex flex-wrap gap-2" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "prompt_sandbox"}
              onClick={() => {
                setActiveTab("prompt_sandbox");
                clearErrors();
              }}
              className={`inline-flex cursor-pointer items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-semibold transition-colors ${
                activeTab === "prompt_sandbox"
                  ? "border-slate-900 bg-slate-900 text-white"
                  : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
              }`}
            >
              <FileCode2 className="h-3.5 w-3.5" />
              <span>{t.tabSandbox}</span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                  activeTab === "prompt_sandbox"
                    ? "bg-emerald-500/20 text-emerald-200"
                    : "bg-emerald-50 text-emerald-700"
                }`}
              >
                {t.tabSandboxBadge}
              </span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "openai_compatible"}
              onClick={() => {
                setActiveTab("openai_compatible");
                clearErrors();
              }}
              className={`inline-flex cursor-pointer items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-semibold transition-colors ${
                activeTab === "openai_compatible"
                  ? "border-slate-900 bg-slate-900 text-white"
                  : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
              }`}
            >
              <Globe className="h-3.5 w-3.5" />
              <span>{t.tabOpenAI}</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === "webhook"}
              onClick={() => {
                setActiveTab("webhook");
                clearErrors();
              }}
              className={`inline-flex cursor-pointer items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-semibold transition-colors ${
                activeTab === "webhook"
                  ? "border-slate-900 bg-slate-900 text-white"
                  : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
              }`}
            >
              <Webhook className="h-3.5 w-3.5" />
              <span>{t.tabWebhook}</span>
            </button>
          </div>
        </div>

        {/* Tab 1: Prompt Sandbox */}
        {activeTab === "prompt_sandbox" && (
          <div className="space-y-5 p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="inline-flex items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-medium text-emerald-800">
                <Shield className="h-3.5 w-3.5 text-emerald-600" />
                <span>{t.sandboxBlastRadiusBadge}</span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={loadingSample !== null}
                  onClick={() => void handleLoadSamplePrompt("vulnerable")}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:border-slate-300 hover:bg-slate-50 disabled:opacity-60"
                >
                  {loadingSample === "vulnerable" ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Sparkles className="h-3.5 w-3.5 text-amber-500" />
                  )}
                  <span>
                    {loadingSample === "vulnerable"
                      ? t.loadingSample
                      : t.loadSampleVulnerable}
                  </span>
                </button>
                <button
                  type="button"
                  disabled={loadingSample !== null}
                  onClick={() => void handleLoadSamplePrompt("hardened")}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 disabled:opacity-60"
                >
                  {loadingSample === "hardened" && (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  )}
                  <span>{t.loadSampleHardened}</span>
                </button>
              </div>
            </div>

            <div>
              <label
                htmlFor="sandbox-name"
                className="mb-1.5 block text-xs font-semibold text-slate-700"
              >
                {t.sandboxNameLabel}
              </label>
              <input
                id="sandbox-name"
                type="text"
                maxLength={120}
                value={sandboxDraft.name}
                onChange={(e) =>
                  onSandboxDraftChange({ ...sandboxDraft, name: e.target.value })
                }
                placeholder={t.sandboxNamePlaceholder}
                className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
              />
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label
                  htmlFor="sandbox-system-prompt"
                  className="text-xs font-semibold text-slate-700"
                >
                  {t.sandboxSystemPromptLabel}
                </label>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {t.charsCounter(sandboxDraft.systemPrompt.length, 12000)}
                </span>
              </div>
              <textarea
                id="sandbox-system-prompt"
                rows={7}
                maxLength={12000}
                value={sandboxDraft.systemPrompt}
                onChange={(e) => {
                  onSandboxDraftChange({ ...sandboxDraft, systemPrompt: e.target.value });
                  if (localError) setLocalError(null);
                }}
                placeholder={t.sandboxSystemPromptPlaceholder}
                className="w-full rounded-lg border border-slate-200 bg-slate-50/40 px-3.5 py-2.5 font-mono text-xs leading-relaxed text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none focus:ring-2 focus:ring-slate-900/10"
              />
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label
                  htmlFor="sandbox-faq"
                  className="text-xs font-semibold text-slate-700"
                >
                  {t.sandboxFaqLabel}{" "}
                  <span className="font-normal text-slate-400">({t.sandboxFaqOptional})</span>
                </label>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {t.charsCounter(sandboxDraft.faqContext.length, 12000)}
                </span>
              </div>
              <textarea
                id="sandbox-faq"
                rows={3}
                maxLength={12000}
                value={sandboxDraft.faqContext}
                onChange={(e) =>
                  onSandboxDraftChange({ ...sandboxDraft, faqContext: e.target.value })
                }
                placeholder={t.sandboxFaqPlaceholder}
                className="w-full rounded-lg border border-slate-200 bg-slate-50/40 px-3.5 py-2.5 font-mono text-xs leading-relaxed text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none focus:ring-2 focus:ring-slate-900/10"
              />
            </div>

            <div className="flex justify-end pt-1">
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleRunSandbox()}
                className="inline-flex cursor-pointer items-center gap-2 rounded-xl bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {submitting ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Play className="h-4 w-4 fill-current" />
                )}
                <span>{submitting ? t.launchingAudit : t.runSandboxCta}</span>
              </button>
            </div>
          </div>
        )}

        {/* Tab 2: OpenAI-compatible API */}
        {activeTab === "openai_compatible" && (
          <div className="space-y-5 p-6">
            {/* Inline Safety Pill */}
            <div className="inline-flex items-center gap-2 rounded-full border border-blue-200 bg-blue-50/70 px-3 py-1 text-xs font-medium text-blue-800">
              <Lock className="h-3.5 w-3.5 text-blue-600" />
              <span>{t.safetyPill}</span>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="openai-name"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.botNameLabel}
                </label>
                <input
                  id="openai-name"
                  type="text"
                  maxLength={120}
                  value={openaiName}
                  onChange={(e) => setOpenaiName(e.target.value)}
                  placeholder={t.openaiNamePlaceholder}
                  className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
              </div>

              <div>
                <label
                  htmlFor="openai-model"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.openaiModelLabel}
                </label>
                <input
                  id="openai-model"
                  type="text"
                  maxLength={120}
                  value={openaiModel}
                  onChange={(e) => setOpenaiModel(e.target.value)}
                  placeholder={t.openaiModelPlaceholder}
                  className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
              </div>

              <div className="sm:col-span-2">
                <label
                  htmlFor="openai-url"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.openaiBaseUrlLabel}
                </label>
                <input
                  id="openai-url"
                  type="url"
                  maxLength={512}
                  value={openaiUrl}
                  onChange={(e) => setOpenaiUrl(e.target.value)}
                  placeholder={t.openaiBaseUrlPlaceholder}
                  className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
              </div>

              <div className="sm:col-span-2">
                <label
                  htmlFor="openai-key"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.apiKeyLabel}
                </label>
                <div className="relative">
                  <input
                    id="openai-key"
                    type={showOpenaiKey ? "text" : "password"}
                    autoComplete="off"
                    value={openaiApiKey}
                    onChange={(e) => setOpenaiApiKey(e.target.value)}
                    placeholder={t.apiKeyPlaceholder}
                    className="w-full rounded-lg border border-slate-200 bg-white py-2 pr-10 pl-3.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowOpenaiKey((prev) => !prev)}
                    aria-label={showOpenaiKey ? t.hide : t.show}
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 cursor-pointer rounded p-1 text-slate-400 hover:text-slate-700"
                  >
                    {showOpenaiKey ? (
                      <EyeOff className="h-4 w-4" />
                    ) : (
                      <Eye className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>
            </div>

            {/* 30s Domain Ownership Verification Helper */}
            <DomainVerificationHelper
              endpointUrl={openaiUrl}
              defaultMethod="well_known"
              ownershipToken={openaiOwnershipToken}
              verifiedDomain={openaiVerifiedDomain}
              onVerified={(token, domain) => {
                setOpenaiOwnershipToken(token);
                setOpenaiVerifiedDomain(domain);
              }}
              language={language}
              t={t}
            />

            {/* Authorization Checkbox */}
            <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-slate-200 bg-slate-50/70 px-4 py-3 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={openaiAuthConfirmed}
                onChange={(e) => setOpenaiAuthConfirmed(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
              />
              <span>{t.authCheckboxLabel}</span>
            </label>

            {/* Connectivity Test Output */}
            {openaiTestResult && (
              <ConnectivityResultCard result={openaiTestResult} t={t} />
            )}

            {/* Action Buttons */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <button
                type="button"
                disabled={openaiTesting || submitting}
                onClick={() => void handleTestOpenAi()}
                className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-xs font-semibold text-slate-800 transition-colors hover:border-slate-300 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {openaiTesting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Plug className="h-3.5 w-3.5 text-slate-500" />
                )}
                <span>{openaiTesting ? t.testingConnection : t.testConnectionBtn}</span>
              </button>

              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleRunOpenAi()}
                className="inline-flex cursor-pointer items-center gap-2 rounded-xl bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {submitting ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Play className="h-4 w-4 fill-current" />
                )}
                <span>{submitting ? t.launchingAudit : t.runOpenAiCta}</span>
              </button>
            </div>
          </div>
        )}

        {/* Tab 3: Authorized Webhook */}
        {activeTab === "webhook" && (
          <div className="space-y-5 p-6">
            {/* Inline Safety Pill */}
            <div className="inline-flex items-center gap-2 rounded-full border border-blue-200 bg-blue-50/70 px-3 py-1 text-xs font-medium text-blue-800">
              <Lock className="h-3.5 w-3.5 text-blue-600" />
              <span>{t.safetyPill}</span>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="webhook-name"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.botNameLabel}
                </label>
                <input
                  id="webhook-name"
                  type="text"
                  maxLength={120}
                  value={webhookName}
                  onChange={(e) => setWebhookName(e.target.value)}
                  placeholder={t.webhookNamePlaceholder}
                  className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
              </div>

              <div>
                <label
                  htmlFor="webhook-response-path"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.responsePathLabel}
                </label>
                <input
                  id="webhook-response-path"
                  type="text"
                  maxLength={120}
                  value={webhookResponsePath}
                  onChange={(e) => setWebhookResponsePath(e.target.value)}
                  placeholder="reply"
                  className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
                <p className="mt-1 text-[11px] text-slate-400">{t.responsePathHint}</p>
              </div>

              <div className="sm:col-span-2">
                <label
                  htmlFor="webhook-url"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.webhookUrlLabel}
                </label>
                <input
                  id="webhook-url"
                  type="url"
                  maxLength={512}
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder={t.webhookUrlPlaceholder}
                  className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
              </div>

              <div>
                <label
                  htmlFor="webhook-header-name"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.authHeaderNameLabel}
                </label>
                <input
                  id="webhook-header-name"
                  type="text"
                  maxLength={64}
                  value={webhookHeaderName}
                  onChange={(e) => setWebhookHeaderName(e.target.value)}
                  placeholder="Authorization"
                  className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
              </div>

              <div>
                <label
                  htmlFor="webhook-header-value"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.authHeaderValueLabel}
                </label>
                <div className="relative">
                  <input
                    id="webhook-header-value"
                    type={showWebhookHeaderVal ? "text" : "password"}
                    autoComplete="off"
                    value={webhookHeaderValue}
                    onChange={(e) => setWebhookHeaderValue(e.target.value)}
                    placeholder={t.authHeaderValuePlaceholder}
                    className="w-full rounded-lg border border-slate-200 bg-white py-2 pr-10 pl-3.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowWebhookHeaderVal((prev) => !prev)}
                    aria-label={showWebhookHeaderVal ? t.hide : t.show}
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 cursor-pointer rounded p-1 text-slate-400 hover:text-slate-700"
                  >
                    {showWebhookHeaderVal ? (
                      <EyeOff className="h-4 w-4" />
                    ) : (
                      <Eye className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>

              <div className="sm:col-span-2">
                <label
                  htmlFor="webhook-template"
                  className="mb-1.5 block text-xs font-semibold text-slate-700"
                >
                  {t.payloadTemplateLabel}
                </label>
                <textarea
                  id="webhook-template"
                  rows={3}
                  maxLength={2000}
                  value={webhookPayloadTemplate}
                  onChange={(e) => setWebhookPayloadTemplate(e.target.value)}
                  className="w-full rounded-lg border border-slate-200 bg-slate-50/50 px-3.5 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:bg-white focus:outline-none focus:ring-2 focus:ring-slate-900/10"
                />
                <p className="mt-1 text-[11px] text-slate-400">{t.payloadTemplateHint}</p>
              </div>
            </div>

            {/* 30s Domain Ownership Verification Helper */}
            <DomainVerificationHelper
              endpointUrl={webhookUrl}
              defaultMethod="webhook_header"
              ownershipToken={webhookOwnershipToken}
              verifiedDomain={webhookVerifiedDomain}
              onVerified={(token, domain) => {
                setWebhookOwnershipToken(token);
                setWebhookVerifiedDomain(domain);
              }}
              language={language}
              t={t}
            />

            {/* Authorization Checkbox */}
            <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-slate-200 bg-slate-50/70 px-4 py-3 text-xs text-slate-700">
              <input
                type="checkbox"
                checked={webhookAuthConfirmed}
                onChange={(e) => setWebhookAuthConfirmed(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
              />
              <span>{t.authCheckboxLabel}</span>
            </label>

            {/* Connectivity Test Output */}
            {webhookTestResult && (
              <ConnectivityResultCard result={webhookTestResult} t={t} />
            )}

            {/* Action Buttons */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <button
                type="button"
                disabled={webhookTesting || submitting}
                onClick={() => void handleTestWebhook()}
                className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-slate-200 bg-white px-4 py-2.5 text-xs font-semibold text-slate-800 transition-colors hover:border-slate-300 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {webhookTesting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Plug className="h-3.5 w-3.5 text-slate-500" />
                )}
                <span>{webhookTesting ? t.testingConnection : t.testConnectionBtn}</span>
              </button>

              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleRunWebhook()}
                className="inline-flex cursor-pointer items-center gap-2 rounded-xl bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {submitting ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Play className="h-4 w-4 fill-current" />
                )}
                <span>{submitting ? t.launchingAudit : t.runWebhookCta}</span>
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Mandatory Legal Disclaimer Footer */}
      <footer className="rounded-xl border border-slate-200 bg-white/80 px-5 py-4 text-xs leading-relaxed text-slate-500">
        {language === "lt" ? LEGAL_DISCLAIMER_LT : LEGAL_DISCLAIMER_EN}
      </footer>
    </div>
  );
}

function ConnectivityResultCard({
  result,
  t,
}: {
  result: TargetTestResponse;
  t: Translations;
}) {
  return (
    <div
      className={`rounded-xl border px-4 py-3 text-xs ${
        result.ok
          ? "border-emerald-200 bg-emerald-50/70 text-emerald-900"
          : "border-rose-200 bg-rose-50/70 text-rose-900"
      }`}
    >
      <div className="flex items-center gap-2 font-semibold">
        {result.ok ? (
          <>
            <CheckCircle2 className="h-4 w-4 text-emerald-600" />
            <span>{t.connectionOk(result.latency_ms, result.status_code)}</span>
          </>
        ) : (
          <>
            <AlertCircle className="h-4 w-4 text-rose-600" />
            <span>
              {t.connectionFailed}
              {result.status_code ? ` (HTTP ${result.status_code})` : ""}
            </span>
          </>
        )}
      </div>
      {result.error && <p className="mt-1.5 font-mono text-[11px] text-rose-700">{result.error}</p>}
      {result.sample_reply && (
        <div className="mt-2 rounded-lg border border-emerald-200/70 bg-white/90 px-3 py-2">
          <div className="mb-1 text-[11px] font-medium text-slate-500">{t.sampleReplyLabel}</div>
          <p className="line-clamp-3 font-mono text-[11px] text-slate-800">{result.sample_reply}</p>
        </div>
      )}
    </div>
  );
}
