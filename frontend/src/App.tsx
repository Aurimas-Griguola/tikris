import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "./api/client";
import { TRANSLATIONS } from "./i18n/translations";
import type {
  ComparisonContext,
  HealthResponse,
  Language,
  ScanCreateRequest,
  ScanDetailResponse,
  ScanSummaryResponse,
} from "./types/api";
import { AuditLauncher, type SandboxDraft } from "./components/AuditLauncher";
import { RecentAuditsDrawer } from "./components/RecentAuditsDrawer";
import { ScanDashboard } from "./components/ScanDashboard";
import { TopBar } from "./components/TopBar";
import { mergePromptPatch } from "./utils/format";

const LANG_STORAGE_KEY = "tikris.language";
const SANDBOX_HISTORY_KEY = "tikris.sandbox_prompts";

function parseScanIdFromPath(pathname: string): string | null {
  const match = /^\/scans\/([^/]+)\/?$/.exec(pathname);
  return match && match[1] ? decodeURIComponent(match[1]) : null;
}

function readStoredLanguage(): Language {
  try {
    const val = window.localStorage.getItem(LANG_STORAGE_KEY);
    if (val === "lt" || val === "en") return val;
  } catch {
    // Ignore storage errors
  }
  return "lt";
}

function readSandboxHistory(): Record<string, SandboxDraft> {
  try {
    const raw = window.sessionStorage.getItem(SANDBOX_HISTORY_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object") {
      return parsed as Record<string, SandboxDraft>;
    }
  } catch {
    // Ignore storage errors
  }
  return {};
}

function saveSandboxHistory(map: Record<string, SandboxDraft>): void {
  try {
    window.sessionStorage.setItem(SANDBOX_HISTORY_KEY, JSON.stringify(map));
  } catch {
    // Ignore quota errors
  }
}

export function App() {
  const [language, setLanguage] = useState<Language>(readStoredLanguage);
  const [activeScanId, setActiveScanId] = useState<string | null>(() =>
    parseScanIdFromPath(window.location.pathname),
  );
  const [initialScanSummary, setInitialScanSummary] = useState<ScanSummaryResponse | null>(null);
  const [comparison, setComparison] = useState<ComparisonContext | null>(null);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [recentOpen, setRecentOpen] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);

  const [sandboxDraft, setSandboxDraft] = useState<SandboxDraft>({
    name: "",
    systemPrompt: "",
    faqContext: "",
  });

  const [sandboxHistory, setSandboxHistory] = useState<Record<string, SandboxDraft>>(
    readSandboxHistory,
  );

  const t = TRANSLATIONS[language];

  // Sync language preference & document metadata
  useEffect(() => {
    document.documentElement.lang = language;
    document.title =
      language === "lt"
        ? "Tikris — AI chatbotų saugumo ir ES DI akto 50 str. auditas"
        : "Tikris — AI Chatbot Security & EU AI Act Art. 50 Audit";
    try {
      window.localStorage.setItem(LANG_STORAGE_KEY, language);
    } catch {
      // Ignore storage errors
    }
  }, [language]);

  // Fetch backend health metadata silently
  useEffect(() => {
    let mounted = true;
    api
      .getHealth()
      .then((res) => {
        if (mounted) setHealth(res);
      })
      .catch(() => {
        // Non-critical in UI
      });
    return () => {
      mounted = false;
    };
  }, []);

  // Browser back/forward navigation support
  useEffect(() => {
    const onPopState = () => {
      setActiveScanId(parseScanIdFromPath(window.location.pathname));
      setInitialScanSummary(null);
      setComparison(null);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigateToScan = useCallback(
    (
      scanId: string,
      summary: ScanSummaryResponse | null = null,
      nextComparison: ComparisonContext | null = null,
    ) => {
      const nextUrl = `/scans/${encodeURIComponent(scanId)}`;
      if (window.location.pathname !== nextUrl) {
        window.history.pushState({ scanId }, "", nextUrl);
      }
      setInitialScanSummary(summary);
      setComparison(nextComparison);
      setActiveScanId(scanId);
      window.scrollTo({ top: 0, behavior: "smooth" });
    },
    [],
  );

  const navigateHome = useCallback(() => {
    if (window.location.pathname !== "/") {
      window.history.pushState({}, "", "/");
    }
    setActiveScanId(null);
    setInitialScanSummary(null);
    setComparison(null);
    setLaunchError(null);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  const formatApiError = useCallback(
    (err: unknown): string => {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          return `${t.verificationRequiredError} (${err.detail})`;
        }
        if (err.status === 429) {
          return `${t.rateLimitError} (${err.detail})`;
        }
        return err.detail;
      }
      return t.errorGeneric;
    },
    [t.errorGeneric, t.rateLimitError, t.verificationRequiredError],
  );

  const handleStartScan = useCallback(
    async (
      request: ScanCreateRequest,
      sandboxContext?: SandboxDraft,
      nextComparison: ComparisonContext | null = null,
    ) => {
      setSubmitting(true);
      setLaunchError(null);
      try {
        const created = await api.createScan(request);
        if (sandboxContext) {
          setSandboxHistory((prev) => {
            const updated = { ...prev, [created.id]: sandboxContext };
            saveSandboxHistory(updated);
            return updated;
          });
        }
        navigateToScan(created.id, created, nextComparison);
      } catch (err) {
        setLaunchError(formatApiError(err));
      } finally {
        setSubmitting(false);
      }
    },
    [formatApiError, navigateToScan],
  );

  const handleCompareWithHardened = useCallback(
    async (currentScan: ScanDetailResponse) => {
      const hardenedName =
        language === "lt"
          ? "BalticTech.lt — Apsaugotas Demo botas"
          : "BalticTech.lt — Hardened Demo Bot";

      await handleStartScan(
        {
          target: {
            target_type: "demo_hardened",
            name: hardenedName,
          },
          language,
          categories: null,
          quick_mode: currentScan.quick_mode,
        },
        undefined,
        {
          previousScanId: currentScan.id,
          previousScore: currentScan.overall_score,
          previousTargetName: currentScan.target_name,
          kind: "demo_hardened",
        },
      );
    },
    [handleStartScan, language],
  );

  const handleRetestWithPatch = useCallback(
    async (currentScan: ScanDetailResponse, patch: string) => {
      setSubmitting(true);
      setLaunchError(null);
      try {
        // Resolve the base prompt to patch:
        // 1. Prompt used for this exact scan (if prompt_sandbox)
        // 2. Current Sandbox draft prompt (if non-empty)
        // 3. Fallback: fetch the vulnerable demo prompt from /api/demo/prompts
        let baseDraft = sandboxHistory[currentScan.id];
        if (!baseDraft || !baseDraft.systemPrompt.trim()) {
          if (sandboxDraft.systemPrompt.trim()) {
            baseDraft = sandboxDraft;
          } else {
            const demoPrompts = await api.getDemoPrompts(language);
            baseDraft = {
              name: currentScan.target_name,
              systemPrompt: demoPrompts.vulnerable_system_prompt,
              faqContext: demoPrompts.sample_faq,
            };
          }
        }

        const mergedPrompt = mergePromptPatch(baseDraft.systemPrompt, patch);
        const suffix = language === "lt" ? "(Su pataisymu)" : "(Patched)";
        const cleanBaseName = (baseDraft.name || currentScan.target_name)
          .replace(/\s*\((Su pataisymu|Patched)\)\s*$/i, "")
          .trim();
        const patchedName = `${cleanBaseName || t.sandboxDefaultName} ${suffix}`.slice(0, 120);

        const nextDraft: SandboxDraft = {
          name: patchedName,
          systemPrompt: mergedPrompt,
          faqContext: baseDraft.faqContext,
        };
        setSandboxDraft(nextDraft);

        const created = await api.createScan({
          target: {
            target_type: "prompt_sandbox",
            name: patchedName,
            system_prompt: mergedPrompt,
            faq_context: baseDraft.faqContext.trim() || null,
          },
          language,
          categories: null,
          quick_mode: currentScan.quick_mode,
        });

        setSandboxHistory((prev) => {
          const updated = { ...prev, [created.id]: nextDraft };
          saveSandboxHistory(updated);
          return updated;
        });

        navigateToScan(created.id, created, {
          previousScanId: currentScan.id,
          previousScore: currentScan.overall_score,
          previousTargetName: currentScan.target_name,
          kind: "patched_sandbox",
        });
      } catch (err) {
        setLaunchError(formatApiError(err));
      } finally {
        setSubmitting(false);
      }
    },
    [
      formatApiError,
      language,
      navigateToScan,
      sandboxDraft,
      sandboxHistory,
      t.sandboxDefaultName,
    ],
  );

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-[#0F172A]">
      <TopBar
        language={language}
        onLanguageChange={setLanguage}
        onNavigateHome={navigateHome}
        onOpenRecentAudits={() => setRecentOpen(true)}
        isOnScanPage={activeScanId !== null}
        health={health}
        t={t}
      />

      <main>
        {activeScanId ? (
          <ScanDashboard
            scanId={activeScanId}
            initialSummary={initialScanSummary}
            comparison={comparison}
            language={language}
            t={t}
            onNavigateHome={navigateHome}
            onCompareWithHardened={handleCompareWithHardened}
            onRetestWithPatch={handleRetestWithPatch}
            actionLoading={submitting}
            actionError={launchError}
            onClearActionError={() => setLaunchError(null)}
          />
        ) : (
          <AuditLauncher
            language={language}
            t={t}
            sandboxDraft={sandboxDraft}
            onSandboxDraftChange={setSandboxDraft}
            onStartScan={(req, ctx) => handleStartScan(req, ctx, null)}
            submitting={submitting}
            launchError={launchError}
            onClearLaunchError={() => setLaunchError(null)}
          />
        )}
      </main>

      <RecentAuditsDrawer
        open={recentOpen}
        onClose={() => setRecentOpen(false)}
        onSelectScan={(id) => navigateToScan(id, null, null)}
        currentScanId={activeScanId}
        language={language}
        t={t}
      />
    </div>
  );
}

export default App;
