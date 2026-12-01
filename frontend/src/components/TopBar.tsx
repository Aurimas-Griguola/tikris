import { History, Plus } from "lucide-react";
import type { HealthResponse, Language } from "../types/api";
import type { Translations } from "../i18n/translations";

interface TopBarProps {
  language: Language;
  onLanguageChange: (lang: Language) => void;
  onNavigateHome: () => void;
  onOpenRecentAudits: () => void;
  isOnScanPage: boolean;
  health: HealthResponse | null;
  t: Translations;
}

export function TikrisLogoMark() {
  return (
    <svg
      width="28"
      height="28"
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <rect width="32" height="32" rx="8" fill="#0F172A" />
      <path
        d="M16 5.75L24.25 9.1V15.2C24.25 20.35 20.75 24.85 16 26.25C11.25 24.85 7.75 20.35 7.75 15.2V9.1L16 5.75Z"
        stroke="#FFFFFF"
        strokeWidth="1.9"
        strokeLinejoin="round"
      />
      <path
        d="M12.3 16.15L14.85 18.7L19.9 13.45"
        stroke="#10B981"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function TopBar({
  language,
  onLanguageChange,
  onNavigateHome,
  onOpenRecentAudits,
  isOnScanPage,
  health,
  t,
}: TopBarProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur-sm">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-3 px-4 sm:px-6">
        {/* Left: Wordmark + EU AI Act Badge */}
        <div className="flex min-w-0 items-center gap-3">
          <button
            type="button"
            onClick={onNavigateHome}
            className="flex cursor-pointer items-center gap-2.5 rounded-lg text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-slate-400"
          >
            <TikrisLogoMark />
            <span className="text-[17px] font-semibold tracking-tight text-slate-900">Tikris</span>
          </button>

          <span className="hidden items-center rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 text-xs font-medium text-slate-600 md:inline-flex">
            {t.brandBadge}
          </span>

          {health && (
            <span className="hidden items-center gap-1.5 rounded-full border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-500 lg:inline-flex">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              {t.probesCountLabel(health.catalog_probes)}
            </span>
          )}
        </div>

        {/* Right: Actions + Language Toggle */}
        <div className="flex items-center gap-2 sm:gap-2.5">
          {isOnScanPage && (
            <button
              type="button"
              onClick={onNavigateHome}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-50"
            >
              <Plus className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{t.newAudit}</span>
            </button>
          )}

          <button
            type="button"
            onClick={onOpenRecentAudits}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:border-slate-300 hover:bg-slate-50"
          >
            <History className="h-3.5 w-3.5 text-slate-500" />
            <span>{t.recentAudits}</span>
          </button>

          <div
            role="group"
            aria-label="Language toggle"
            className="inline-flex items-center rounded-lg border border-slate-200 bg-slate-100/80 p-0.5"
          >
            <button
              type="button"
              onClick={() => onLanguageChange("lt")}
              className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-semibold transition-colors ${
                language === "lt"
                  ? "bg-white text-slate-900 shadow-xs"
                  : "text-slate-500 hover:text-slate-800"
              }`}
            >
              LT
            </button>
            <button
              type="button"
              onClick={() => onLanguageChange("en")}
              className={`cursor-pointer rounded-md px-2.5 py-1 text-xs font-semibold transition-colors ${
                language === "en"
                  ? "bg-white text-slate-900 shadow-xs"
                  : "text-slate-500 hover:text-slate-800"
              }`}
            >
              EN
            </button>
          </div>
        </div>
      </div>
    </header>
  );
}
