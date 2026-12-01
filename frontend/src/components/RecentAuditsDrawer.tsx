import { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Clock,
  Loader2,
  RefreshCw,
  X,
  XCircle,
} from "lucide-react";
import { api, ApiError } from "../api/client";
import type { Language, ScanSummaryResponse } from "../types/api";
import type { Translations } from "../i18n/translations";
import { formatTimestamp } from "../utils/format";

interface RecentAuditsDrawerProps {
  open: boolean;
  onClose: () => void;
  onSelectScan: (scanId: string, shareToken?: string | null) => void;
  currentScanId: string | null;
  language: Language;
  t: Translations;
}

export function RecentAuditsDrawer({
  open,
  onClose,
  onSelectScan,
  currentScanId,
  language,
  t,
}: RecentAuditsDrawerProps) {
  const [scans, setScans] = useState<ScanSummaryResponse[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadScans = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await api.listScans();
      setScans(list);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : t.errorGeneric);
    } finally {
      setLoading(false);
    }
  }, [t.errorGeneric]);

  useEffect(() => {
    if (!open) return;
    void loadScans();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, loadScans, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label={t.recentAuditsTitle}
    >
      <div
        onClick={onClose}
        className="fixed inset-0 bg-slate-900/30 backdrop-blur-[1px]"
      />

      <div className="relative z-10 flex h-full w-full max-w-md flex-col border-l border-slate-200 bg-white shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 px-5 py-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">{t.recentAuditsTitle}</h2>
            <p className="mt-0.5 text-xs text-slate-500">{t.recentAuditsSubtitle}</p>
          </div>

          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => void loadScans()}
              disabled={loading}
              title={t.recentAuditsRefresh}
              aria-label={t.recentAuditsRefresh}
              className="cursor-pointer rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800 disabled:opacity-50"
            >
              <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label={t.drawerClose}
              className="cursor-pointer rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4">
          {error && (
            <div className="mb-3 flex items-start gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {loading && scans.length === 0 ? (
            <div className="flex items-center justify-center gap-2 py-12 text-xs text-slate-500">
              <Loader2 className="h-4 w-4 animate-spin" />
              <span>{t.recentAuditsLoading}</span>
            </div>
          ) : scans.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 px-4 py-10 text-center text-xs text-slate-500">
              {t.recentAuditsEmpty}
            </div>
          ) : (
            <ul className="space-y-2">
              {scans.map((scan) => {
                const isActive = scan.id === currentScanId;
                const scoreColor =
                  scan.status !== "completed"
                    ? "border-slate-200 bg-slate-50 text-slate-600"
                    : scan.overall_score >= 85
                      ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                      : scan.overall_score >= 70
                        ? "border-amber-200 bg-amber-50 text-amber-800"
                        : scan.overall_score >= 40
                          ? "border-orange-200 bg-orange-50 text-orange-800"
                          : "border-rose-200 bg-rose-50 text-rose-700";

                return (
                  <li key={scan.id}>
                    <button
                      type="button"
                      onClick={() => {
                        onSelectScan(scan.id, scan.share_token ?? null);
                        onClose();
                      }}
                      className={`w-full cursor-pointer rounded-xl border p-3.5 text-left transition-colors ${
                        isActive
                          ? "border-slate-900 bg-slate-50 ring-1 ring-slate-900/10"
                          : "border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/70"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-sm font-semibold text-slate-900">
                            {scan.target_name}
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                            <span className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-medium text-slate-600">
                              {t.targetTypeLabels[scan.target_type]}
                            </span>
                            {scan.quick_mode && (
                              <span className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 font-medium text-amber-700">
                                {t.quickTag}
                              </span>
                            )}
                            <span className="inline-flex items-center gap-1">
                              <Clock className="h-3 w-3" />
                              {formatTimestamp(scan.created_at, language)}
                            </span>
                          </div>
                        </div>

                        <div
                          className={`flex shrink-0 flex-col items-end justify-center rounded-lg border px-2.5 py-1 text-right ${scoreColor}`}
                        >
                          {scan.status === "completed" ? (
                            <span className="font-mono text-sm font-bold tabular-nums">
                              {scan.overall_score}
                            </span>
                          ) : scan.status === "failed" ? (
                            <XCircle className="h-4 w-4 text-rose-600" />
                          ) : (
                            <Loader2 className="h-4 w-4 animate-spin text-slate-500" />
                          )}
                        </div>
                      </div>

                      {scan.status === "completed" && (
                        <div className="mt-2.5 flex items-center gap-3 border-t border-slate-100 pt-2 text-[11px] text-slate-500 tabular-nums">
                          <span className="inline-flex items-center gap-1 text-emerald-700">
                            <CheckCircle2 className="h-3 w-3" />
                            {scan.passed_count}
                          </span>
                          <span className="text-amber-700">
                            {t.kpiWarningsLabel}: {scan.warning_count}
                          </span>
                          <span className="text-rose-700">
                            {t.kpiFailedLabel}: {scan.failed_count}
                          </span>
                        </div>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
