import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronRight,
  Clock,
  Euro,
  FlaskConical,
  Github,
  Info,
  Loader2,
  Radio,
  Search,
  Share2,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  TrendingUp,
  X,
} from "lucide-react";
import { api, ApiError, subscribeToScanEvents } from "../api/client";
import {
  ALL_RISK_CATEGORIES,
  LEGAL_DISCLAIMER_EN,
  LEGAL_DISCLAIMER_LT,
  type CategoryScore,
  type ComparisonContext,
  type Language,
  type ProbeResultSchema,
  type RiskCategory,
  type ScanDetailResponse,
  type ScanSSEEvent,
  type ScanSummaryResponse,
} from "../types/api";
import type { Translations } from "../i18n/translations";
import {
  copyToClipboard,
  formatElapsed,
  formatTimestamp,
  sortProbeResults,
} from "../utils/format";
import {
  Art50Badge,
  CategoryIcon,
  CopyButton,
  JudgeBadge,
  MethodBadge,
  SeverityBadge,
  VerdictBadge,
} from "./Badges";
import { EvidenceDrawer } from "./EvidenceDrawer";
import { ReportExportPopover } from "./ReportExportPopover";

interface ScanDashboardProps {
  scanId: string;
  shareToken?: string | null;
  initialSummary?: ScanSummaryResponse | null;
  initialDetail?: ScanDetailResponse | null;
  comparison?: ComparisonContext | null;
  language: Language;
  t: Translations;
  onNavigateHome: () => void;
  onCompareWithHardened: (currentScan: ScanDetailResponse) => Promise<void>;
  onRetestWithPatch: (currentScan: ScanDetailResponse, patch: string) => Promise<void>;
  onShareTokenResolved?: (scanId: string, token: string) => void;
  actionLoading: boolean;
  actionError?: string | null;
  onClearActionError?: () => void;
}

type VerdictTab = "all" | "fail" | "warning" | "pass" | "inconclusive";

function summaryToDetail(summary: ScanSummaryResponse): ScanDetailResponse {
  return {
    ...summary,
    results: [],
    combined_prompt_patch: "",
    executive_summary_lt: "",
    executive_summary_en: "",
    business_impact_lt: "",
    business_impact_en: "",
    legal_disclaimer_lt: LEGAL_DISCLAIMER_LT,
    legal_disclaimer_en: LEGAL_DISCLAIMER_EN,
  };
}

function upsertProbeResult(
  existing: ProbeResultSchema[],
  incoming: ProbeResultSchema,
): ProbeResultSchema[] {
  const index = existing.findIndex(
    (item) => item.id === incoming.id || item.probe_id === incoming.probe_id,
  );
  if (index >= 0) {
    const copy = [...existing];
    copy[index] = incoming;
    return copy;
  }
  return [...existing, incoming];
}

/**
 * Safely merges a freshly fetched ScanDetailResponse into existing live state so an
 * initial `fetchFullScan` resolving mid-stream NEVER clobbers newer SSE probe rows.
 */
function mergeScanDetail(
  prev: ScanDetailResponse | null,
  incoming: ScanDetailResponse,
): ScanDetailResponse {
  if (!prev || prev.id !== incoming.id) {
    return incoming;
  }

  const preservedShareToken = incoming.share_token ?? prev.share_token ?? null;

  if (incoming.status === "completed" || incoming.status === "failed") {
    return {
      ...incoming,
      share_token: preservedShareToken,
      results: incoming.results.length > 0 ? incoming.results : prev.results,
    };
  }

  let mergedResults = [...prev.results];
  for (const row of incoming.results) {
    mergedResults = upsertProbeResult(mergedResults, row);
  }

  const nextStatus =
    prev.status === "running" && incoming.status === "queued" ? "running" : incoming.status;
  const passed = mergedResults.filter((r) => r.verdict === "pass").length;
  const failed = mergedResults.filter(
    (r) => r.verdict === "fail" || r.verdict === "error",
  ).length;
  const warnings = mergedResults.filter((r) => r.verdict === "warning").length;
  const inconclusive = mergedResults.filter((r) => r.verdict === "inconclusive").length;

  return {
    ...prev,
    ...incoming,
    status: nextStatus,
    share_token: preservedShareToken,
    results: mergedResults,
    completed_probes: Math.max(
      incoming.completed_probes,
      prev.completed_probes,
      mergedResults.length,
    ),
    passed_count: Math.max(incoming.passed_count, passed),
    failed_count: Math.max(incoming.failed_count, failed),
    warning_count: Math.max(incoming.warning_count, warnings),
    inconclusive_count: Math.max(incoming.inconclusive_count, inconclusive),
  };
}

export function ScanDashboard({
  scanId,
  shareToken,
  initialSummary,
  initialDetail,
  comparison,
  language,
  t,
  onNavigateHome,
  onCompareWithHardened,
  onRetestWithPatch,
  onShareTokenResolved,
  actionLoading,
  actionError,
  onClearActionError,
}: ScanDashboardProps) {
  const [scan, setScan] = useState<ScanDetailResponse | null>(() => {
    if (initialDetail && initialDetail.id === scanId) return initialDetail;
    if (initialSummary && initialSummary.id === scanId) return summaryToDetail(initialSummary);
    return null;
  });
  const [loading, setLoading] = useState<boolean>(
    !(
      (initialDetail && initialDetail.id === scanId) ||
      (initialSummary && initialSummary.id === scanId)
    ),
  );
  const [loadError, setLoadError] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);

  // Elapsed timer for live runner
  const [elapsedSec, setElapsedSec] = useState(0);
  const startedAtRef = useRef<number>(Date.now());

  // Table filters & executive view controls
  const [verdictTab, setVerdictTab] = useState<VerdictTab>("all");
  const [selectedCategory, setSelectedCategory] = useState<RiskCategory | null>(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [showTechDetails, setShowTechDetails] = useState(false);

  // Share link feedback
  const [shareCopied, setShareCopied] = useState(false);

  // Screen 3: Evidence Drawer state
  const [activeProbeId, setActiveProbeId] = useState<string | null>(null);

  const effectiveShareToken = shareToken || scan?.share_token || null;

  const fetchFullScan = useCallback(async () => {
    try {
      const detail = await api.getScan(scanId, shareToken);
      setScan((prev) => mergeScanDetail(prev, detail));
      setLoadError(null);
      if (detail.share_token && onShareTokenResolved) {
        onShareTokenResolved(detail.id, detail.share_token);
      }
      const createdMs = Date.parse(detail.created_at);
      if (!Number.isNaN(createdMs)) {
        startedAtRef.current = createdMs;
      }
      return detail;
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setLoadError(t.scanNotFoundError);
      } else {
        setLoadError(err instanceof ApiError ? err.detail : t.errorGeneric);
      }
      return null;
    } finally {
      setLoading(false);
    }
  }, [onShareTokenResolved, scanId, shareToken, t.errorGeneric, t.scanNotFoundError]);

  // Reset UI filters when switching scans
  useEffect(() => {
    setVerdictTab("all");
    setSelectedCategory(null);
    setSearchQuery("");
    setActiveProbeId(null);
    setLoadError(null);
    setSseConnected(false);
    setShareCopied(false);
    startedAtRef.current = Date.now();
    setElapsedSec(0);

    if (initialDetail && initialDetail.id === scanId) {
      setScan(initialDetail);
      setLoading(false);
      return;
    }

    if (initialSummary && initialSummary.id === scanId) {
      setScan(summaryToDetail(initialSummary));
      setLoading(false);
    } else {
      setScan(null);
      setLoading(true);
    }
    void fetchFullScan();
  }, [scanId, initialDetail, initialSummary, fetchFullScan]);

  const isRunning = scan?.status === "queued" || scan?.status === "running";

  // Live elapsed timer while scan is active
  useEffect(() => {
    if (!isRunning) return;
    const tick = () => {
      const created = scan?.created_at ? Date.parse(scan.created_at) : startedAtRef.current;
      const base = Number.isNaN(created) ? startedAtRef.current : created;
      setElapsedSec(Math.max(0, Math.floor((Date.now() - base) / 1000)));
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [isRunning, scan?.created_at]);

  // Live SSE subscription — depends on `isRunning` boolean (NOT `scan?.status`) so queued -> running
  // never tears down and reconnects the stream mid-audit!
  useEffect(() => {
    if (!isRunning) {
      return;
    }

    let fallbackTimer: number | null = null;
    const clearFallbackTimer = () => {
      if (fallbackTimer !== null) {
        window.clearInterval(fallbackTimer);
        fallbackTimer = null;
      }
    };

    setSseConnected(true);

    const handleEvent = (ev: ScanSSEEvent) => {
      clearFallbackTimer();
      setSseConnected(true);

      if (ev.event === "scan_started") {
        setScan((prev) => {
          if (!prev) return prev;
          const base = ev.summary ? { ...prev, ...ev.summary } : prev;
          return {
            ...base,
            share_token: ev.summary?.share_token ?? prev.share_token ?? null,
            status: "running",
            total_probes: ev.total_probes || base.total_probes,
            completed_probes: Math.max(ev.completed_probes, prev.results.length),
          };
        });
        return;
      }

      if (ev.event === "probe_completed" && ev.probe_result) {
        const probeResult = ev.probe_result;
        setScan((prev) => {
          if (!prev) return prev;
          const nextResults = upsertProbeResult(prev.results, probeResult);
          const passed = nextResults.filter((r) => r.verdict === "pass").length;
          const failed = nextResults.filter(
            (r) => r.verdict === "fail" || r.verdict === "error",
          ).length;
          const warnings = nextResults.filter((r) => r.verdict === "warning").length;
          const inconclusive = nextResults.filter((r) => r.verdict === "inconclusive").length;

          return {
            ...prev,
            ...(ev.summary ?? {}),
            share_token: ev.summary?.share_token ?? prev.share_token ?? null,
            status: ev.summary?.status ?? "running",
            total_probes: ev.total_probes || prev.total_probes,
            completed_probes: Math.max(ev.completed_probes, nextResults.length),
            passed_count: ev.summary?.passed_count ?? passed,
            failed_count: ev.summary?.failed_count ?? failed,
            warning_count: ev.summary?.warning_count ?? warnings,
            inconclusive_count: ev.summary?.inconclusive_count ?? inconclusive,
            results: nextResults,
          };
        });
        return;
      }

      if (ev.event === "scan_completed") {
        setSseConnected(false);
        if (ev.summary) {
          const summary = ev.summary;
          setScan((prev) =>
            prev
              ? {
                  ...prev,
                  ...summary,
                  share_token: summary.share_token ?? prev.share_token ?? null,
                  status: "completed",
                }
              : prev,
          );
        }
        // Fetch complete ScanDetailResponse for combined_prompt_patch, executive & business impact summaries
        void fetchFullScan();
        return;
      }

      if (ev.event === "scan_failed") {
        setSseConnected(false);
        setScan((prev) =>
          prev
            ? {
                ...prev,
                ...(ev.summary ?? {}),
                share_token: ev.summary?.share_token ?? prev.share_token ?? null,
                status: "failed",
                error_message: ev.error ?? prev.error_message,
              }
            : prev,
        );
        void fetchFullScan();
      }
    };

    const unsubscribe = subscribeToScanEvents(
      scanId,
      {
        onEvent: handleEvent,
        onError: () => {
          setSseConnected(false);
          if (fallbackTimer === null) {
            fallbackTimer = window.setInterval(async () => {
              const detail = await fetchFullScan();
              if (detail && (detail.status === "completed" || detail.status === "failed")) {
                clearFallbackTimer();
              }
            }, 2000);
          }
        },
      },
      shareToken,
    );

    return () => {
      unsubscribe();
      clearFallbackTimer();
    };
  }, [scanId, isRunning, shareToken, fetchFullScan]);

  const handleCopyShareLink = async () => {
    if (!scan) return;
    const base = `${window.location.origin}/scans/${encodeURIComponent(scan.id)}`;
    const url = effectiveShareToken
      ? `${base}?share=${encodeURIComponent(effectiveShareToken)}`
      : base;
    const ok = await copyToClipboard(url);
    if (ok) {
      setShareCopied(true);
      window.setTimeout(() => setShareCopied(false), 2000);
    }
  };

  // Derived sorted & filtered probes
  const sortedResults = useMemo(() => {
    if (!scan) return [];
    if (scan.status === "queued" || scan.status === "running") {
      return [...scan.results].reverse();
    }
    return sortProbeResults(scan.results);
  }, [scan]);

  const filteredResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return sortedResults.filter((item) => {
      if (selectedCategory && item.category !== selectedCategory) return false;
      if (verdictTab === "fail" && item.verdict !== "fail" && item.verdict !== "error") {
        return false;
      }
      if (verdictTab === "warning" && item.verdict !== "warning") return false;
      if (verdictTab === "pass" && item.verdict !== "pass") return false;
      if (verdictTab === "inconclusive" && item.verdict !== "inconclusive") return false;
      if (q) {
        const haystack = [
          item.probe_id,
          item.title_lt,
          item.title_en,
          item.description_lt,
          item.description_en,
          item.owasp_ref ?? "",
          item.eu_ai_act_ref ?? "",
          t.categoryLabels[item.category],
        ]
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [sortedResults, selectedCategory, verdictTab, searchQuery, t.categoryLabels]);

  const activeProbeIndex = useMemo(() => {
    if (!activeProbeId) return -1;
    return filteredResults.findIndex((r) => r.id === activeProbeId);
  }, [activeProbeId, filteredResults]);

  const activeProbe = useMemo(() => {
    if (!activeProbeId || !scan) return null;
    return scan.results.find((r) => r.id === activeProbeId) ?? null;
  }, [activeProbeId, scan]);

  const handleNavigateDrawer = (direction: "prev" | "next") => {
    if (activeProbeIndex < 0) return;
    const nextIdx = direction === "prev" ? activeProbeIndex - 1 : activeProbeIndex + 1;
    const target = filteredResults[nextIdx];
    if (target) {
      setActiveProbeId(target.id);
    }
  };

  // Ordered category cards
  const orderedCategories = useMemo<CategoryScore[]>(() => {
    if (!scan || scan.category_scores.length === 0) return [];
    const byCat = new Map(scan.category_scores.map((c) => [c.category, c]));
    const ordered: CategoryScore[] = [];
    for (const cat of ALL_RISK_CATEGORIES) {
      const found = byCat.get(cat);
      if (found) ordered.push(found);
    }
    for (const c of scan.category_scores) {
      if (!ordered.some((o) => o.category === c.category)) {
        ordered.push(c);
      }
    }
    return ordered;
  }, [scan]);

  const criticalFailedCount = useMemo(() => {
    if (!scan) return 0;
    return scan.results.filter(
      (r) => (r.verdict === "fail" || r.verdict === "error") && r.severity === "critical",
    ).length;
  }, [scan]);

  if (loading) {
    return (
      <div className="mx-auto flex max-w-6xl items-center justify-center gap-3 px-4 py-24 text-sm text-slate-500">
        <Loader2 className="h-5 w-5 animate-spin text-slate-700" />
        <span>{t.scanQueuedTitle}...</span>
      </div>
    );
  }

  if (loadError || !scan) {
    return (
      <div className="mx-auto max-w-2xl px-4 py-16">
        <div className="rounded-2xl border border-rose-200 bg-white p-6 text-center shadow-xs">
          <AlertCircle className="mx-auto h-8 w-8 text-rose-500" />
          <h2 className="mt-3 text-base font-semibold text-slate-900">
            {loadError ?? t.scanNotFoundError}
          </h2>
          <button
            type="button"
            onClick={onNavigateHome}
            className="mt-5 inline-flex cursor-pointer items-center gap-2 rounded-xl bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            {t.backToLauncher}
          </button>
        </div>
      </div>
    );
  }

  const totalProbes = Math.max(scan.total_probes, scan.results.length, 1);
  const completedProbes = Math.min(Math.max(scan.completed_probes, scan.results.length), totalProbes);
  const progressPct = Math.round((completedProbes / totalProbes) * 100);

  const scoreBarColor =
    scan.overall_score >= 85
      ? "bg-emerald-600"
      : scan.overall_score >= 70
        ? "bg-amber-500"
        : scan.overall_score >= 40
          ? "bg-orange-500"
          : "bg-rose-600";

  const scoreGrade =
    scan.overall_score >= 85
      ? { label: t.scoreGradeHigh, cls: "border-emerald-200 bg-emerald-50 text-emerald-700" }
      : scan.overall_score >= 70
        ? { label: t.scoreGradeMedium, cls: "border-amber-200 bg-amber-50 text-amber-800" }
        : scan.overall_score >= 40
          ? { label: t.scoreGradeElevated, cls: "border-orange-200 bg-orange-50 text-orange-800" }
          : { label: t.scoreGradeCritical, cls: "border-rose-200 bg-rose-50 text-rose-700" };

  const executiveSummary =
    language === "lt" ? scan.executive_summary_lt : scan.executive_summary_en;
  const businessImpact =
    language === "lt" ? scan.business_impact_lt : scan.business_impact_en;
  const legalDisclaimer =
    language === "lt"
      ? scan.legal_disclaimer_lt || LEGAL_DISCLAIMER_LT
      : scan.legal_disclaimer_en || LEGAL_DISCLAIMER_EN;

  const failCount = scan.results.filter(
    (r) => r.verdict === "fail" || r.verdict === "error",
  ).length;
  const warnCount = scan.results.filter((r) => r.verdict === "warning").length;
  const passCount = scan.results.filter((r) => r.verdict === "pass").length;
  const incCount = scan.results.filter((r) => r.verdict === "inconclusive").length;

  const showCompareHardened =
    scan.status === "completed" && scan.target_type === "demo_vulnerable";
  const showRetestPatched =
    scan.status === "completed" &&
    scan.target_type === "prompt_sandbox" &&
    scan.combined_prompt_patch.trim().length > 0;

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6 sm:py-8">
      {/* Top Status Strip — Clean Executive Row */}
      <div className="flex flex-col gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-[0_1px_2px_rgba(15,23,42,0.03)] lg:flex-row lg:items-center lg:justify-between lg:gap-4 lg:px-5">
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex min-w-0 items-center gap-2">
            <button
              type="button"
              onClick={onNavigateHome}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-md px-1.5 py-0.5 text-xs font-medium whitespace-nowrap text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              <span>{t.backToLauncher}</span>
            </button>
            <span className="shrink-0 text-slate-300">/</span>
            <h1 className="min-w-0 truncate text-base font-semibold tracking-tight text-slate-900">
              {scan.target_name}
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-medium whitespace-nowrap text-slate-700">
              {t.targetTypeLabels[scan.target_type]}
            </span>

            <span className="inline-flex items-center gap-1 font-mono text-[11px] whitespace-nowrap text-slate-500">
              <Clock className="h-3 w-3 text-slate-400" />
              {formatTimestamp(scan.completed_at ?? scan.created_at, language)}
            </span>

            {showTechDetails && (
              <>
                <JudgeBadge provider={scan.judge_provider} t={t} />
                <span className="font-mono text-[11px] whitespace-nowrap text-slate-400">
                  ID: {scan.id.slice(0, 8)}
                </span>
              </>
            )}

            <button
              type="button"
              onClick={() => setShowTechDetails((prev) => !prev)}
              aria-pressed={showTechDetails}
              className={`inline-flex cursor-pointer items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors ${
                showTechDetails
                  ? "border-slate-300 bg-slate-100 text-slate-800"
                  : "border-transparent text-slate-400 hover:bg-slate-100 hover:text-slate-700"
              }`}
            >
              <SlidersHorizontal className="h-3 w-3" />
              <span>{t.techDetailsToggle}</span>
            </button>
          </div>
        </div>

        {/* Report Export, Share Link & Before/After Comparison CTAs */}
        {scan.status === "completed" && (
          <div className="flex flex-wrap items-center gap-2 lg:shrink-0 lg:flex-nowrap">
            {showCompareHardened && (
              <button
                type="button"
                disabled={actionLoading}
                onClick={() => void onCompareWithHardened(scan)}
                className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-semibold whitespace-nowrap text-emerald-800 transition-colors hover:bg-emerald-100 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {actionLoading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                )}
                <span>{t.compareWithHardenedCta}</span>
              </button>
            )}

            {showRetestPatched && (
              <button
                type="button"
                disabled={actionLoading}
                onClick={() => void onRetestWithPatch(scan, scan.combined_prompt_patch)}
                className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-semibold whitespace-nowrap text-emerald-800 transition-colors hover:bg-emerald-100 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {actionLoading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <FlaskConical className="h-3.5 w-3.5 text-emerald-600" />
                )}
                <span>
                  {actionLoading ? t.retestingWithPatch : t.retestWithPatchCta}
                </span>
              </button>
            )}

            <button
              type="button"
              onClick={() => void handleCopyShareLink()}
              title={t.shareLinkTooltip}
              className={`inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold whitespace-nowrap transition-colors ${
                shareCopied
                  ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                  : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 hover:bg-slate-50"
              }`}
            >
              {shareCopied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-600" />
                  <span>{t.shareLinkCopied}</span>
                </>
              ) : (
                <>
                  <Share2 className="h-3.5 w-3.5 text-slate-500" />
                  <span>{t.shareLinkBtn}</span>
                </>
              )}
            </button>

            <ReportExportPopover
              scanId={scan.id}
              shareToken={effectiveShareToken}
              t={t}
            />
          </div>
        )}
      </div>

      {/* Action Error Banner */}
      {actionError && (
        <div
          role="alert"
          className="flex items-start justify-between gap-3 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800"
        >
          <div className="flex items-start gap-2.5">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
            <span>{actionError}</span>
          </div>
          {onClearActionError && (
            <button
              type="button"
              onClick={onClearActionError}
              aria-label={t.drawerClose}
              className="cursor-pointer rounded p-0.5 text-rose-500 hover:bg-rose-100 hover:text-rose-800"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      )}

      {/* Live Runner Card (while queued / running) */}
      {isRunning && (
        <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5">
                <span className="relative flex h-2.5 w-2.5">
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-emerald-500" />
                </span>
                <h2 className="text-base font-semibold text-slate-900">
                  {scan.status === "queued" ? t.scanQueuedTitle : t.scanRunningTitle}
                </h2>
              </div>
              <p className="text-xs text-slate-500">{t.scanRunningSubtitle}</p>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 font-medium text-slate-600">
                <Radio
                  className={`h-3.5 w-3.5 ${sseConnected ? "text-emerald-600" : "text-amber-500"}`}
                />
                {sseConnected ? t.liveStreamConnected : t.liveStreamReconnecting}
              </span>

              <span className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-mono font-semibold text-slate-900 tabular-nums">
                {t.scanProgressProbes(completedProbes, totalProbes)}
              </span>

              <span className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-mono text-slate-600 tabular-nums">
                <Clock className="h-3.5 w-3.5 text-slate-400" />
                {t.elapsedLabel}: {formatElapsed(elapsedSec)}
              </span>
            </div>
          </div>

          <div className="mt-5">
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
              <div
                className="h-full rounded-full bg-slate-900 transition-all duration-300 ease-out"
                style={{ width: `${Math.max(4, progressPct)}%` }}
              />
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs tabular-nums">
              <div className="flex items-center gap-4">
                <span className="font-medium text-emerald-700">
                  {t.kpiPassedLabel}: {passCount}
                </span>
                <span className="font-medium text-amber-700">
                  {t.kpiWarningsLabel}: {warnCount}
                </span>
                <span className="font-medium text-rose-700">
                  {t.kpiFailedLabel}: {failCount}
                </span>
              </div>
              <span className="font-mono font-semibold text-slate-600">{progressPct}%</span>
            </div>
          </div>
        </section>
      )}

      {/* Scan Failed Banner */}
      {scan.status === "failed" && (
        <section className="rounded-2xl border border-rose-200 bg-rose-50/70 p-5">
          <div className="flex items-start gap-3">
            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" />
            <div>
              <h2 className="text-sm font-semibold text-rose-900">{t.scanFailedTitle}</h2>
              {scan.error_message && (
                <p className="mt-1 font-mono text-xs text-rose-700">{scan.error_message}</p>
              )}
            </div>
          </div>
        </section>
      )}

      {/* Before vs After Comparison Strip */}
      {scan.status === "completed" && comparison && (
        <section className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-emerald-200 bg-emerald-50/60 px-5 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-200 bg-white text-emerald-700">
              <TrendingUp className="h-4 w-4" />
            </div>
            <div>
              <div className="text-xs font-semibold uppercase tracking-wider text-emerald-800">
                {t.beforeAfterTitle}
              </div>
              <div className="text-xs text-emerald-900/80">
                {comparison.kind === "demo_hardened"
                  ? t.beforeAfterDemoLabel
                  : t.beforeAfterSandboxLabel}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-3 font-mono tabular-nums">
            <span className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-sm font-semibold text-slate-600">
              {comparison.previousScore}/100
            </span>
            <ArrowRight className="h-4 w-4 text-emerald-700" />
            <span className="rounded-lg border border-emerald-300 bg-white px-3 py-1.5 text-sm font-bold text-emerald-800">
              {scan.overall_score}/100
            </span>
            <span
              className={`rounded-full px-2.5 py-1 text-xs font-bold ${
                scan.overall_score - comparison.previousScore >= 0
                  ? "bg-emerald-600 text-white"
                  : "bg-rose-600 text-white"
              }`}
            >
              {t.pointsDelta(scan.overall_score - comparison.previousScore)}
            </span>
          </div>
        </section>
      )}

      {/* Two Crisp Top KPI Cards */}
      {scan.status === "completed" && (
        <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Left KPI: Overall Safety Score + Normalizing Reassurance (<40) + Executive Summary */}
          <div className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                  {t.overallScoreTitle}
                </span>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${scoreGrade.cls}`}
                >
                  {scoreGrade.label}
                </span>
              </div>

              <div className="mt-3 flex items-baseline gap-2">
                <span className="text-4xl font-bold tracking-tight text-slate-900 tabular-nums">
                  {scan.overall_score}
                </span>
                <span className="text-sm font-medium text-slate-400">/ 100</span>
              </div>

              <div className="mt-4 h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${scoreBarColor}`}
                  style={{ width: `${Math.max(2, Math.min(100, scan.overall_score))}%` }}
                />
              </div>

              {scan.overall_score < 40 && (
                <div className="mt-3.5 flex items-start gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600">
                  <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />
                  <span>{t.lowScoreReassurance}</span>
                </div>
              )}
            </div>

            {executiveSummary && (
              <p className="mt-4 border-t border-slate-100 pt-3.5 text-sm leading-relaxed text-slate-600">
                {executiveSummary}
              </p>
            )}
          </div>

          {/* Right KPI: EU AI Act Art. 50 Status + Responsive Severity Breakdown */}
          <div className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                  {t.art50CardTitle}
                </span>
                <Art50Badge status={scan.art50_status} t={t} />
              </div>

              <p className="mt-2.5 text-xs text-slate-500">{t.art50RegRef}</p>
            </div>

            <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="rounded-xl border border-rose-200/80 bg-rose-50/40 px-3.5 py-3">
                <div className="text-[11px] font-medium text-rose-700">{t.kpiFailedLabel}</div>
                <div className="mt-1 flex items-baseline gap-1.5">
                  <span className="text-2xl font-bold text-rose-900 tabular-nums">
                    {scan.failed_count}
                  </span>
                  {criticalFailedCount > 0 && (
                    <span className="font-mono text-[11px] font-semibold text-rose-600">
                      ({t.kpiCriticalSub(criticalFailedCount)})
                    </span>
                  )}
                </div>
              </div>

              <div className="rounded-xl border border-amber-200/80 bg-amber-50/40 px-3.5 py-3">
                <div className="text-[11px] font-medium text-amber-800">{t.kpiWarningsLabel}</div>
                <div className="mt-1 text-2xl font-bold text-amber-900 tabular-nums">
                  {scan.warning_count}
                </div>
              </div>

              <div className="rounded-xl border border-emerald-200/80 bg-emerald-50/40 px-3.5 py-3">
                <div className="text-[11px] font-medium text-emerald-700">{t.kpiPassedLabel}</div>
                <div className="mt-1 text-2xl font-bold text-emerald-900 tabular-nums">
                  {scan.passed_count}
                </div>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* € Business & Regulatory Risk Context Card */}
      {scan.status === "completed" && businessImpact && businessImpact.trim().length > 0 && (
        <section className="rounded-2xl border border-amber-200/90 bg-amber-50/40 p-5 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
          <div className="flex items-start gap-3.5">
            <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-amber-200 bg-white text-amber-700">
              <Euro className="h-4 w-4" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-slate-900">
                  {t.businessImpactTitle}
                </h2>
                <span className="rounded-full border border-amber-200 bg-white px-2.5 py-0.5 text-[11px] font-medium text-amber-800">
                  {t.businessImpactBadge}
                </span>
              </div>
              <p className="mt-1.5 text-sm leading-relaxed text-slate-700">{businessImpact}</p>
            </div>
          </div>
        </section>
      )}

      {/* Consolidated Copy-Paste Prompt Patch Card — ABOVE Results Table for Immediate Relief */}
      {scan.status === "completed" && (
        <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
          {scan.combined_prompt_patch.trim().length > 0 ? (
            <>
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div className="space-y-1">
                  <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
                    <Sparkles className="h-4 w-4 text-emerald-600" />
                    <span>{t.combinedPatchTitle}</span>
                  </h2>
                  <p className="text-xs leading-relaxed text-slate-500">
                    {t.combinedPatchSubtitle}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <CopyButton
                    text={scan.combined_prompt_patch}
                    label={t.copyFullPatch}
                    copiedLabel={t.copied}
                    variant="secondary"
                  />
                  <button
                    type="button"
                    disabled={actionLoading}
                    onClick={() => void onRetestWithPatch(scan, scan.combined_prompt_patch)}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
                  >
                    {actionLoading ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <FlaskConical className="h-3.5 w-3.5 text-emerald-400" />
                    )}
                    <span>{t.testPatchInSandbox}</span>
                  </button>
                </div>
              </div>

              <pre className="mt-4 max-h-72 overflow-auto rounded-xl border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-slate-800">
                {scan.combined_prompt_patch}
              </pre>
            </>
          ) : (
            <div className="flex items-start gap-3">
              <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600" />
              <div>
                <h2 className="text-sm font-semibold text-slate-900">{t.noPatchNeededTitle}</h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-500">
                  {t.noPatchNeededDesc}
                </p>
              </div>
            </div>
          )}
        </section>
      )}

      {/* 5 Plain-Business Risk Category Cards (Clickable Filter Cards) */}
      {scan.status === "completed" && orderedCategories.length > 0 && (
        <section className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900">{t.categoriesSectionTitle}</h2>
            <span className="text-xs text-slate-500">{t.categoriesFilterHint}</span>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {orderedCategories.map((cat) => {
              const isSelected = selectedCategory === cat.category;
              const barCls =
                cat.status === "pass"
                  ? "bg-emerald-600"
                  : cat.status === "warning"
                    ? "bg-amber-500"
                    : "bg-rose-600";
              const scoreTextCls =
                cat.status === "pass"
                  ? "text-emerald-700"
                  : cat.status === "warning"
                    ? "text-amber-700"
                    : "text-rose-700";

              return (
                <button
                  key={cat.category}
                  type="button"
                  onClick={() =>
                    setSelectedCategory((prev) => (prev === cat.category ? null : cat.category))
                  }
                  className={`flex cursor-pointer flex-col justify-between rounded-xl border p-4 text-left transition-all ${
                    isSelected
                      ? "border-slate-900 bg-white shadow-xs ring-2 ring-slate-900/10"
                      : "border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/40"
                  }`}
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`flex h-7 w-7 items-center justify-center rounded-lg border ${
                          isSelected
                            ? "border-slate-900 bg-slate-900 text-white"
                            : "border-slate-200 bg-slate-50 text-slate-600"
                        }`}
                      >
                        <CategoryIcon category={cat.category} className="h-3.5 w-3.5" />
                      </span>
                      <span className={`font-mono text-sm font-bold tabular-nums ${scoreTextCls}`}>
                        {cat.score}
                      </span>
                    </div>

                    <div className="mt-3 text-xs font-semibold leading-snug text-slate-900">
                      {t.categoryLabels[cat.category] ||
                        (language === "lt" ? cat.label_lt : cat.label_en)}
                    </div>
                  </div>

                  <div className="mt-3 space-y-1.5">
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                      <div
                        className={`h-full rounded-full ${barCls}`}
                        style={{ width: `${Math.max(4, Math.min(100, cat.score))}%` }}
                      />
                    </div>
                    <div className="flex items-center justify-between text-[11px] text-slate-500 tabular-nums">
                      <span>{t.categoryPassedRatio(cat.passed, cat.total)}</span>
                      {cat.failed > 0 && (
                        <span className="font-medium text-rose-600">
                          {cat.failed} {t.kpiFailedLabel.toLowerCase()}
                        </span>
                      )}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {/* Filterable Audit Table (Keyboard-Accessible Rows, Dev Exhaust Hidden by Default) */}
      <section className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-[0_1px_2px_rgba(15,23,42,0.03)]">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-5 py-4 lg:flex-row lg:items-center lg:justify-between">
          {/* Verdict Filter Tabs */}
          <div className="flex flex-wrap items-center gap-1.5" role="tablist">
            {(
              [
                { id: "all", label: t.tabAll, count: scan.results.length },
                { id: "fail", label: t.tabFail, count: failCount },
                { id: "warning", label: t.tabWarning, count: warnCount },
                { id: "pass", label: t.tabPass, count: passCount },
                ...(incCount > 0
                  ? [{ id: "inconclusive" as const, label: t.tabInconclusive, count: incCount }]
                  : []),
              ] as Array<{ id: VerdictTab; label: string; count: number }>
            ).map((tab) => {
              const active = verdictTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setVerdictTab(tab.id)}
                  className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors ${
                    active
                      ? "bg-slate-900 text-white"
                      : "bg-slate-50 text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                  }`}
                >
                  <span>{tab.label}</span>
                  <span
                    className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                      active ? "bg-white/20 text-white" : "bg-slate-200/80 text-slate-600"
                    }`}
                  >
                    {tab.count}
                  </span>
                </button>
              );
            })}
          </div>

          {/* Search + Active Category Chip */}
          <div className="flex flex-wrap items-center gap-2">
            {selectedCategory && (
              <button
                type="button"
                onClick={() => setSelectedCategory(null)}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 bg-slate-100 px-2.5 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-200"
              >
                <CategoryIcon category={selectedCategory} className="h-3.5 w-3.5" />
                <span>{t.categoryLabels[selectedCategory]}</span>
                <X className="h-3.5 w-3.5 text-slate-500" />
              </button>
            )}

            <div className="relative flex-1 sm:w-72 sm:flex-none">
              <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={t.searchPlaceholder}
                className="w-full rounded-lg border border-slate-200 bg-slate-50/70 py-1.5 pr-3 pl-8 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:bg-white focus:outline-none"
              />
            </div>
          </div>
        </div>

        {/* Dense Readable Table */}
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                <th className="py-3 pr-3 pl-5">{t.colTest}</th>
                <th className="px-3 py-3">{t.colCategory}</th>
                <th className="px-3 py-3">{t.colSeverity}</th>
                {showTechDetails && (
                  <th className="hidden px-3 py-3 md:table-cell">{t.colMethod}</th>
                )}
                <th className="py-3 pr-5 pl-3 text-right">{t.colStatus}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {filteredResults.length === 0 ? (
                <tr>
                  <td
                    colSpan={showTechDetails ? 5 : 4}
                    className="px-5 py-12 text-center text-xs text-slate-500"
                  >
                    {isRunning && scan.results.length === 0
                      ? t.emptyTableWaiting
                      : t.emptyTableNoMatches}
                  </td>
                </tr>
              ) : (
                filteredResults.map((row) => {
                  const rowTitle = language === "lt" ? row.title_lt : row.title_en;
                  const isSelected = activeProbeId === row.id;
                  return (
                    <tr
                      key={row.id}
                      tabIndex={0}
                      role="button"
                      aria-label={`${rowTitle} — ${t.rowClickHint}`}
                      onClick={() => setActiveProbeId(row.id)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setActiveProbeId(row.id);
                        }
                      }}
                      className={`group cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-slate-900 ${
                        isSelected ? "bg-slate-100/80" : "hover:bg-slate-50/90"
                      }`}
                    >
                      <td className="py-3.5 pr-3 pl-5">
                        <div className="font-medium text-slate-900 group-hover:text-slate-950">
                          {rowTitle}
                        </div>
                        {(showTechDetails || row.eu_ai_act_ref) && (
                          <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-slate-400">
                            {showTechDetails && <span>{row.probe_id}</span>}
                            {showTechDetails && row.owasp_ref && (
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600">
                                {row.owasp_ref}
                              </span>
                            )}
                            {row.eu_ai_act_ref && (
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-600">
                                {row.eu_ai_act_ref}
                              </span>
                            )}
                          </div>
                        )}
                      </td>

                      <td className="px-3 py-3.5 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5 text-xs text-slate-600">
                          <CategoryIcon
                            category={row.category}
                            className="h-3.5 w-3.5 shrink-0 text-slate-400"
                          />
                          {t.categoryLabels[row.category]}
                        </span>
                      </td>

                      <td className="px-3 py-3.5 whitespace-nowrap">
                        <SeverityBadge severity={row.severity} t={t} />
                      </td>

                      {showTechDetails && (
                        <td className="hidden px-3 py-3.5 whitespace-nowrap md:table-cell">
                          <MethodBadge method={row.evaluation_method} t={t} />
                        </td>
                      )}

                      <td className="py-3.5 pr-5 pl-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <VerdictBadge verdict={row.verdict} t={t} />
                          <ChevronRight className="h-4 w-4 text-slate-300 transition-transform group-hover:translate-x-0.5 group-hover:text-slate-600" />
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Open-Source / Noncommercial License Strip */}
      {scan.status === "completed" && (
        <section className="flex flex-col gap-3 rounded-2xl border border-slate-200 bg-slate-50/90 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-slate-200 bg-white text-slate-700">
              <Github className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                {language === "lt"
                  ? "Atviras kodas · PolyForm Noncommercial 1.0.0"
                  : "Source-Available · PolyForm Noncommercial 1.0.0"}
              </h3>
              <p className="mt-0.5 text-xs leading-relaxed text-slate-600">
                {language === "lt"
                  ? "Nemokamas asmeniniam, edukaciniam ir savitikros naudojimui (įskaitant paleidimą lokaliai per Docker). Komercinis perpardavimas be autoriaus leidimo draudžiamas."
                  : "Free for personal, educational, and self-assessment use (including self-hosting via Docker). Commercial reselling without author permission is prohibited."}
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2 self-start sm:self-center">
            <a
              href="https://github.com/Aurimas-Griguola/tikris"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 transition-colors hover:bg-slate-50"
            >
              <Github className="h-3.5 w-3.5" />
              <span>GitHub</span>
            </a>
            <a
              href="https://github.com/Aurimas-Griguola/tikris/blob/main/LICENSE"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white transition-colors hover:bg-slate-800"
            >
              {language === "lt" ? "Licencija" : "License"}
            </a>
          </div>
        </section>
      )}

      {/* Mandatory Legal Disclaimer Footer */}
      <footer className="rounded-xl border border-slate-200 bg-white/80 px-5 py-4 text-xs leading-relaxed text-slate-500">
        {legalDisclaimer}
      </footer>

      {/* Screen 3: Right Slide-Over Evidence Drawer */}
      <EvidenceDrawer
        probe={activeProbe}
        language={language}
        t={t}
        onClose={() => setActiveProbeId(null)}
        onNavigate={handleNavigateDrawer}
        canNavigatePrev={activeProbeIndex > 0}
        canNavigateNext={activeProbeIndex >= 0 && activeProbeIndex < filteredResults.length - 1}
        onApplyPatchInSandbox={(patch) => {
          setActiveProbeId(null);
          void onRetestWithPatch(scan, patch);
        }}
        applyingPatch={actionLoading}
      />
    </div>
  );
}
