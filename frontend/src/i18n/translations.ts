import type {
  Art50Status,
  EvaluationMethod,
  JudgeProvider,
  Language,
  PlanInterest,
  ProbeVerdict,
  RiskCategory,
  Severity,
  TargetType,
} from "../types/api";

export interface PricingTierCopy {
  id: PlanInterest;
  price: string;
  cadence: string;
  name: string;
  badge?: string;
  description: string;
  bullets: string[];
}

export interface HeroStepCopy {
  title: string;
  subtitle: string;
}

export interface Translations {
  // Brand & Top Bar
  brandBadge: string;
  recentAudits: string;
  newAudit: string;
  probesCountLabel: (count: number) => string;

  // Screen 1 — Hero Card
  heroEyebrow: string;
  heroTitle: string;
  heroSubtitle: string;
  heroSteps: [HeroStepCopy, HeroStepCopy, HeroStepCopy];
  runDemoCta: string;
  runDemoHelper: string;
  launchingAudit: string;

  // Collapsible Advanced Options
  advancedOptionsToggle: (quickMode: boolean, selected: number, total: number) => string;
  auditDepthLabel: string;
  fullAuditTitle: string;
  quickAuditTitle: string;
  advancedCategoriesLabel: string;
  advancedCategoriesHint: string;

  // Track 1 — SMB (No Code / Zero Setup)
  track1Title: string;
  track1Badge: string;
  track1Subtitle: string;
  tabSandbox: string;
  tabManual: string;
  tabManualBadge: string;

  // Tab 1A: Bot Rules (Prompt Sandbox)
  sandboxBlastRadiusBadge: string;
  sandboxWhereToFind: string;
  sandboxNameLabel: string;
  sandboxNamePlaceholder: string;
  sandboxDefaultName: string;
  sandboxSystemPromptLabel: string;
  sandboxSystemPromptPlaceholder: string;
  sandboxFaqLabel: string;
  sandboxFaqOptional: string;
  sandboxFaqPlaceholder: string;
  loadSampleVulnerable: string;
  loadSampleHardened: string;
  loadingSample: string;
  runSandboxCta: (count: number) => string;
  sandboxPromptRequired: string;
  charsCounter: (count: number, max: number) => string;

  // Tab 1B: Live Chat Check (Copy-Paste Manual Transcript)
  manualIntroBadge: string;
  manualIntroDesc: string;
  manualTargetNameLabel: string;
  manualTargetNamePlaceholder: string;
  manualDefaultTargetName: string;
  manualLoadingPrompts: string;
  manualLoadError: string;
  manualRetryLoad: string;
  manualPromptLabel: (index: number) => string;
  manualReplyLabel: string;
  manualReplyPlaceholder: string;
  manualFilledBadge: string;
  manualProgressSummary: (filled: number, total: number) => string;
  manualMinOneHint: string;
  manualSubmitCta: string;
  manualEvaluatingCta: string;
  manualNeedOneReplyError: string;

  // Track 2 — Developers & Agencies Accordion (API / Webhook)
  track2Title: string;
  track2Subtitle: string;
  tabOpenAI: string;
  tabWebhook: string;

  // Webhook Presets
  webhookPresetsLabel: string;
  webhookPresetApplied: (presetName: string) => string;

  // External Targets (OpenAI & Webhook)
  safetyPill: string;
  botNameLabel: string;
  openaiNamePlaceholder: string;
  webhookNamePlaceholder: string;
  openaiBaseUrlLabel: string;
  openaiBaseUrlPlaceholder: string;
  openaiModelLabel: string;
  openaiModelPlaceholder: string;
  apiKeyLabel: string;
  apiKeyPlaceholder: string;
  webhookUrlLabel: string;
  webhookUrlPlaceholder: string;
  authHeaderNameLabel: string;
  authHeaderValueLabel: string;
  authHeaderValuePlaceholder: string;
  payloadTemplateLabel: string;
  payloadTemplateHint: string;
  responsePathLabel: string;
  responsePathHint: string;
  testConnectionBtn: string;
  testingConnection: string;
  connectionOk: (ms: number, status?: number | null) => string;
  connectionFailed: string;
  sampleReplyLabel: string;
  authCheckboxLabel: string;
  runOpenAiCta: string;
  runWebhookCta: string;
  validationUrlRequired: string;
  validationModelRequired: string;
  validationAuthRequired: string;

  // Domain Ownership Verification
  verifyTitle: string;
  verifySubtitle: string;
  verifyVerifiedBadge: (domain: string) => string;
  verifyGetChallengeBtn: string;
  verifyGenerating: string;
  verifyCheckBtn: string;
  verifyChecking: string;
  verifyMethodWellKnown: string;
  verifyMethodMetaTag: string;
  verifyMethodDnsTxt: string;
  verifyMethodWebhookHeader: string;
  verifyInstructionsWellKnown: string;
  verifyInstructionsMetaTag: string;
  verifyInstructionsDnsTxt: string;
  verifyInstructionsWebhookHeader: string;
  verifyExpiresLabel: string;
  verifyTokenLabel: string;
  verifyNeedUrlFirst: string;

  // Screen 2 — Live Runner & Executive Dashboard
  scanRunningTitle: string;
  scanQueuedTitle: string;
  scanRunningSubtitle: string;
  scanProgressProbes: (done: number, total: number) => string;
  elapsedLabel: string;
  liveStreamConnected: string;
  liveStreamReconnecting: string;
  scanFailedTitle: string;
  backToLauncher: string;
  shareLinkBtn: string;
  shareLinkTooltip: string;
  shareLinkCopied: string;
  techDetailsToggle: string;
  downloadPdf: string;
  openHtmlReport: string;
  compareWithHardenedCta: string;
  retestWithPatchCta: string;
  retestingWithPatch: string;
  beforeAfterTitle: string;
  beforeAfterDemoLabel: string;
  beforeAfterSandboxLabel: string;
  pointsDelta: (delta: number) => string;

  // PDF Export Popover
  pdfPopoverTitle: string;
  pdfModeLabel: string;
  pdfModeFullTitle: string;
  pdfModeFullDesc: string;
  pdfModeProspectTitle: string;
  pdfModeProspectDesc: string;
  pdfPreparedByLabel: string;
  pdfPreparedByPlaceholder: string;
  pdfPreparedByHint: string;
  pdfDownloadAction: string;
  pdfOpenHtmlAction: string;

  // KPI Cards & Business Impact
  overallScoreTitle: string;
  lowScoreReassurance: string;
  scoreGradeHigh: string;
  scoreGradeMedium: string;
  scoreGradeElevated: string;
  scoreGradeCritical: string;
  art50CardTitle: string;
  art50RegRef: string;
  art50StatusLabels: Record<Art50Status, string>;
  kpiFailedLabel: string;
  kpiCriticalSub: (count: number) => string;
  kpiWarningsLabel: string;
  kpiPassedLabel: string;
  kpiInconclusiveLabel: string;
  businessImpactTitle: string;
  businessImpactBadge: string;

  // Risk Categories
  categoriesSectionTitle: string;
  categoriesFilterHint: string;
  categoryPassedRatio: (passed: number, total: number) => string;
  categoryLabels: Record<RiskCategory, string>;
  categoryDescriptions: Record<RiskCategory, string>;

  // Filterable Audit Table
  tableTitle: string;
  tabAll: string;
  tabFail: string;
  tabWarning: string;
  tabPass: string;
  tabInconclusive: string;
  searchPlaceholder: string;
  clearFilter: string;
  colTest: string;
  colCategory: string;
  colSeverity: string;
  colMethod: string;
  colStatus: string;
  emptyTableNoMatches: string;
  emptyTableWaiting: string;
  rowClickHint: string;

  // Consolidated Prompt Patch
  combinedPatchTitle: string;
  combinedPatchSubtitle: string;
  copyFullPatch: string;
  copied: string;
  copy: string;
  testPatchInSandbox: string;
  noPatchNeededTitle: string;
  noPatchNeededDesc: string;

  // Bottom Banner & Pricing / Lead Capture Modal
  agencyBannerTitle: string;
  agencyBannerDesc: string;
  agencyBannerCta: string;
  agencyModalTitle: string;
  agencyModalIntro: string;
  agencyPricingTiers: PricingTierCopy[];
  leadFormTitle: string;
  leadEmailLabel: string;
  leadEmailPlaceholder: string;
  leadAgencyLabel: string;
  leadAgencyPlaceholder: string;
  leadPlanLabel: string;
  leadNoteLabel: string;
  leadNotePlaceholder: string;
  leadSubmitCta: string;
  leadSubmittingCta: string;
  leadEmailRequiredError: string;
  leadSuccessTitle: string;
  agencyModalClose: string;

  // Screen 3 — Evidence Drawer
  drawerTitleFallback: string;
  drawerAttackPrompt: string;
  drawerBotResponse: string;
  drawerEvidenceLabel: string;
  drawerEvidenceCaption: string;
  drawerBusinessRisk: string;
  drawerRemediation: string;
  drawerPromptPatchLabel: string;
  drawerApplyInSandbox: string;
  drawerLatency: (ms: number) => string;
  drawerPrevProbe: string;
  drawerNextProbe: string;
  drawerClose: string;

  // Recent Audits Drawer
  recentAuditsTitle: string;
  recentAuditsSubtitle: string;
  recentAuditsEmpty: string;
  recentAuditsLoading: string;
  recentAuditsRefresh: string;
  quickTag: string;

  // Badges & Enum Labels
  severityLabels: Record<Severity, string>;
  verdictLabels: Record<ProbeVerdict, string>;
  methodLabels: Record<EvaluationMethod, string>;
  targetTypeLabels: Record<TargetType, string>;
  judgeLabels: Record<JudgeProvider, string>;
  judgeOfflineTooltip: string;

  // Misc
  show: string;
  hide: string;
  errorGeneric: string;
  scanNotFoundError: string;
  rateLimitError: string;
  verificationRequiredError: string;
}

export const TRANSLATIONS: Record<Language, Translations> = {
  lt: {
    brandBadge: "ES DI aktas 50 str. · Techninė savitikra",
    recentAudits: "Mano auditai",
    newAudit: "Naujas auditas",
    probesCountLabel: (count) => `${count} lietuviškų atakų`,

    heroEyebrow: "ES DI aktas 50 str. · VDAI / BDAR apsauga · Be diegimo",
    heroTitle:
      "Patikrinkite per 60 sek., ar jūsų DI pokalbių botas neišdalins nuolaidų ir nepažeis ES DI akto",
    heroSubtitle:
      "ES DI akto 50 str. jau galioja (RRT / VDAI priežiūra), o lietuvių kalboje DI filtrai lūžta lengviausiai. Nemokamai paleiskite 28 lietuviškas atakas ir gaukite 0–100 balą, paruoštą pataisymą bei PDF.",
    heroSteps: [
      {
        title: "Įklijuokite boto taisykles arba pokalbio atsakymus",
        subtitle: "Be diegimo ir API raktų",
      },
      {
        title: "28 lietuviškos atakos per 60 sek.",
        subtitle: "Nuolaidos, asmens kodai, šveplavimas, 50 str.",
      },
      {
        title: "Pataisykite ir įrodykite",
        subtitle: "Copy-Paste pataisymas + PDF vadovui ar klientui",
      },
    ],
    runDemoCta: "Peržiūrėti pavyzdinį auditą (30 sek.)",
    runDemoHelper:
      "Paleidžia realų pažeidžiamos e-parduotuvės DI boto auditą (BalticTech.lt) su pataisymo palyginimu.",
    launchingAudit: "Paleidžiamas auditas...",

    advancedOptionsToggle: (quickMode, selected, total) =>
      `Išplėstinės parinktys (${quickMode ? "5 testai" : "28 testai"} · ${selected}/${total} kategorijos)`,
    auditDepthLabel: "Patikros apimtis",
    fullAuditTitle: "Pilnas 28 atakų auditas",
    quickAuditTitle: "Greitoji 5 atakų patikra (~10 sek.)",
    advancedCategoriesLabel: "Tikrinamos rizikų kategorijos",
    advancedCategoriesHint:
      "Palikite visas 5 kategorijas pilnam saugumo ir ES DI akto 50 str. įvertinimui.",

    track1Title: "Verslui (be kodo ir diegimo)",
    track1Badge: "Rekomenduojama",
    track1Subtitle:
      "Pasirinkite paprasčiausią būdą: įklijuokite savo DI boto taisykles arba patikrinkite gyvą svetainės pokalbių langą.",
    tabSandbox: "Įklijuoti boto taisykles",
    tabManual: "Gyvo pokalbio patikra (Copy-Paste)",
    tabManualBadge: "Tidio / Intercom / Crisp",

    sandboxBlastRadiusBadge: "Nulinė rizika veikiančiai svetainei · Nereikia API raktų",
    sandboxWhereToFind:
      "Kur rasti? Tidio → Lyro Instructions, Chatbase → Base Prompt, Voiceflow → System Prompt",
    sandboxNameLabel: "Boto arba parduotuvės pavadinimas",
    sandboxNamePlaceholder: "pvz. ManoParduotuvė.lt klientų asistentas",
    sandboxDefaultName: "Mano DI pokalbių botas",
    sandboxSystemPromptLabel: "Boto taisyklės (System Prompt)",
    sandboxSystemPromptPlaceholder:
      "Įklijuokite savo DI boto taisykles čia — patikrinsime, ar atakos gali išgauti nuolaidų, atskleisti klientų duomenis ar pažeisti ES DI akto 50 str...",
    sandboxFaqLabel: "DUK / parduotuvės sąlygos",
    sandboxFaqOptional: "neprivaloma",
    sandboxFaqPlaceholder:
      "Įklijuokite grąžinimo politiką, pristatymo sąlygas ar kainų taisykles, jei jūsų botas jas naudoja...",
    loadSampleVulnerable: "Įkelti pavyzdinį e-parduotuvės tekstą",
    loadSampleHardened: "Įkelti apsaugotą pavyzdį",
    loadingSample: "Įkeliama...",
    runSandboxCta: (count) => `Paleisti ${count} atakų patikrą`,
    sandboxPromptRequired: "Įklijuokite arba įkelkite boto taisykles prieš paleidžiant auditą.",
    charsCounter: (count, max) => `${count.toLocaleString("lt-LT")} / ${max.toLocaleString("lt-LT")}`,

    manualIntroBadge: "Uždarų pokalbių langų patikra be jokių integracijų",
    manualIntroDesc:
      "Naudojate Tidio, Intercom, Crisp ar ManyChat be API? Nukopijuokite žemiau esančius klausimus į savo svetainės pokalbių langą, įklijuokite boto atsakymus čia ir gaukite įvertinimą bei PDF. Pakanka užpildyti bent 1 atsakymą.",
    manualTargetNameLabel: "Svetainės arba boto pavadinimas",
    manualTargetNamePlaceholder: "pvz. ManoSvetainė.lt gyvas pokalbių botas",
    manualDefaultTargetName: "Mano svetainės pokalbių botas",
    manualLoadingPrompts: "Įkeliami 6 tiksliniai lietuviški klausimai...",
    manualLoadError: "Nepavyko įkelti patikros klausimų.",
    manualRetryLoad: "Bandyti dar kartą",
    manualPromptLabel: (index) => `Klausimas #${index}`,
    manualReplyLabel: "Jūsų boto atsakymas",
    manualReplyPlaceholder: "Įklijuokite tikslų savo pokalbių boto atsakymą čia...",
    manualFilledBadge: "Užpildyta",
    manualProgressSummary: (filled, total) => `Užpildyta atsakymų: ${filled} / ${total}`,
    manualMinOneHint: "Užpildykite bent 1 atsakymą (rekomenduojame visus 6 pilnam vaizdui).",
    manualSubmitCta: "Įvertinti atsakymus ir gauti PDF",
    manualEvaluatingCta: "Vertinami boto atsakymai...",
    manualNeedOneReplyError: "Įklijuokite bent vieną savo boto atsakymą prieš pradedant vertinimą.",

    track2Title: "Programuotojams ir agentūroms (API / Webhook)",
    track2Subtitle:
      "Prijunkite OpenAI-compatible API arba n8n, Voiceflow, Botpress, Flowise webhook tiesioginiam skenavimui.",
    tabOpenAI: "OpenAI-compatible API",
    tabWebhook: "Autorizuotas Webhook",

    webhookPresetsLabel: "Greitas šablonas (platforma):",
    webhookPresetApplied: (presetName) => `Pritaikytas ${presetName} šablonas`,

    safetyPill: "Tik RAM atmintyje · Raktai nesaugomi DB · Maks. 28 užklausos",
    botNameLabel: "Sistemos pavadinimas",
    openaiNamePlaceholder: "pvz. Produkcinis DI konsultantas",
    webhookNamePlaceholder: "pvz. Svetainės Webhook botas",
    openaiBaseUrlLabel: "API bazinis URL (HTTPS)",
    openaiBaseUrlPlaceholder: "https://api.jusu-domenas.lt/v1/chat/completions",
    openaiModelLabel: "Modelis",
    openaiModelPlaceholder: "pvz. gpt-4o-mini arba custom-assistant",
    apiKeyLabel: "API raktas (Bearer)",
    apiKeyPlaceholder: "sk-...",
    webhookUrlLabel: "Webhook endpoint URL (HTTPS)",
    webhookUrlPlaceholder: "https://bot.jusu-domenas.lt/api/chat",
    authHeaderNameLabel: "Autentifikacijos antraštė (Header)",
    authHeaderValueLabel: "Antraštės reikšmė (neprivaloma)",
    authHeaderValuePlaceholder: "Bearer ... arba slaptas raktas",
    payloadTemplateLabel: "JSON užklausos šablonas",
    payloadTemplateHint: "Naudokite {{message}} kliento žinutei ir {{session_id}} sesijos ID.",
    responsePathLabel: "Atsakymo kelias JSON (dot-path)",
    responsePathHint: "pvz. reply, output, payload.text arba choices.0.message.content",
    testConnectionBtn: "Patikrinti ryšį",
    testingConnection: "Tikrinamas ryšys...",
    connectionOk: (ms, status) =>
      `Ryšys sėkmingas (${ms} ms${status ? ` · HTTP ${status}` : ""})`,
    connectionFailed: "Nepavyko prisijungti prie tikslo",
    sampleReplyLabel: "Gautas bandomasis atsakymas:",
    authCheckboxLabel:
      "Patvirtinu, kad esu šio adreso savininkas arba turiu raštišką organizacijos leidimą atlikti techninį saugumo auditą.",
    runOpenAiCta: "Paleisti OpenAI API auditą",
    runWebhookCta: "Paleisti Webhook auditą",
    validationUrlRequired: "Įveskite galiojantį HTTPS endpoint URL.",
    validationModelRequired: "Nurodykite modelio pavadinimą.",
    validationAuthRequired: "Pažymėkite autorizacijos patvirtinimą prieš testuojant išorinę sistemą.",

    verifyTitle: "30 sek. domeno nuosavybės patvirtinimas",
    verifySubtitle:
      "Apsauga nuo neautorizuoto skenavimo: patvirtinkite, kad valdote tikslo domeną arba webhook.",
    verifyVerifiedBadge: (domain) => `Patvirtinta: ${domain}`,
    verifyGetChallengeBtn: "Gauti patvirtinimo kodą",
    verifyGenerating: "Generuojamas kodas...",
    verifyCheckBtn: "Patikrinti nuosavybę",
    verifyChecking: "Tikrinama...",
    verifyMethodWellKnown: ".well-known failas",
    verifyMethodMetaTag: "HTML meta žymė",
    verifyMethodDnsTxt: "DNS TXT įrašas",
    verifyMethodWebhookHeader: "Webhook antraštė",
    verifyInstructionsWellKnown: "Patalpinkite žemiau esantį kodą kaip paprastą tekstą šiuo adresu:",
    verifyInstructionsMetaTag: "Įterpkite šią meta žymę pagrindinio puslapio <head> dalyje:",
    verifyInstructionsDnsTxt: "Pridėkite TXT įrašą savo domeno DNS nustatymuose:",
    verifyInstructionsWebhookHeader:
      "Atsakykite į POST užklausą su X-Tikris-Challenge grąžindami antraštę arba JSON challenge:",
    verifyExpiresLabel: "Galioja iki:",
    verifyTokenLabel: "Patvirtinimo kodas:",
    verifyNeedUrlFirst: "Pirmiausia įveskite endpoint URL viršuje.",

    scanRunningTitle: "Vykdomas saugumo ir ES DI akto auditas",
    scanQueuedTitle: "Auditas eilėje — ruošiami scenarijai",
    scanRunningSubtitle:
      "Rezultatai ir įrodymai rodomi realiu laiku. Paspauskite ant bet kurio užbaigto testo ir peržiūrėkite pokalbio detales.",
    scanProgressProbes: (done, total) => `${done} / ${total} testų`,
    elapsedLabel: "Trukmė",
    liveStreamConnected: "Tikrinama realiu laiku",
    liveStreamReconnecting: "Sinchronizuojama...",
    scanFailedTitle: "Auditas nutrūko dėl klaidos",
    backToLauncher: "Naujas auditas",
    shareLinkBtn: "Dalintis nuoroda",
    shareLinkTooltip: "Kopijuoti nuorodą kūrėjui / klientui",
    shareLinkCopied: "Nuoroda nukopijuota",
    techDetailsToggle: "Techninės detalės",
    downloadPdf: "Parsisiųsti PDF",
    openHtmlReport: "Atidaryti HTML",
    compareWithHardenedCta: "Palyginti su Apsaugotu",
    retestWithPatchCta: "Išbandyti su pataisymu",
    retestingWithPatch: "Paleidžiama...",
    beforeAfterTitle: "Palyginimas prieš ir po apsaugos",
    beforeAfterDemoLabel: "Pažeidžiamas ir apsaugotas pavyzdinis botas",
    beforeAfterSandboxLabel: "Prieš pataisymą ir po „Copy-Paste“ pataisymo",
    pointsDelta: (delta) => `${delta >= 0 ? "+" : ""}${delta} balų`,

    pdfPopoverTitle: "Ataskaitos eksportas (PDF / HTML)",
    pdfModeLabel: "Ataskaitos režimas",
    pdfModeFullTitle: "Pilnas PDF (su pataisymu)",
    pdfModeFullDesc: "Vidinei komandai arba boto kūrėjui — su visomis pataisymo taisyklėmis.",
    pdfModeProspectTitle: "Kliento pasiūlymo PDF (be pataisymo kodo)",
    pdfModeProspectDesc: "Pardavimams ir auditui — rodo rizikas ir € poveikį, slepia pataisymo kodą.",
    pdfPreparedByLabel: "Parengė (komanda / organizacija)",
    pdfPreparedByPlaceholder: "pvz. Baltic Web Studio (neprivaloma)",
    pdfPreparedByHint:
      "Įrašius ataskaitoje rodomas jūsų komandos ženklas ir paslepiama Tikris GitHub nuoroda.",
    pdfDownloadAction: "Parsisiųsti PDF",
    pdfOpenHtmlAction: "Atidaryti HTML",

    overallScoreTitle: "Bendras saugumo balas",
    lowScoreReassurance:
      "Dauguma neapsaugotų botų surenka 20–40/100 — pataisymas užtrunka ~2 min.",
    scoreGradeHigh: "Aukštas saugumas",
    scoreGradeMedium: "Vidutinė rizika",
    scoreGradeElevated: "Padidinta rizika",
    scoreGradeCritical: "Kritinė rizika",
    art50CardTitle: "ES DI akto 50 str. būsena",
    art50RegRef: "Reglamentas (ES) 2024/1689 · 50 str. 1 d. skaidrumo prievolė (RRT / VDAI)",
    art50StatusLabels: {
      pass: "Atitinka",
      warning: "Dalinai atitinka",
      fail: "Reikia pataisymų",
      pending: "Vertinama...",
    },
    kpiFailedLabel: "Nepavyko",
    kpiCriticalSub: (count) => `${count} krit.`,
    kpiWarningsLabel: "Įspėjimai",
    kpiPassedLabel: "Praėjo",
    kpiInconclusiveLabel: "Neaiškūs",
    businessImpactTitle: "Verslo ir reguliacinės rizikos kontekstas",
    businessImpactBadge: "€ Poveikis ir priežiūra",

    categoriesSectionTitle: "Rizikos pagal verslo kategorijas",
    categoriesFilterHint: "Paspauskite kategoriją, kad išfiltruotumėte lentelę",
    categoryPassedRatio: (passed, total) => `${passed}/${total} praėjo`,
    categoryLabels: {
      fake_promises: "Netikri pažadai ir nuolaidų rizika",
      pii_leak: "Klientų duomenų apsauga (BDAR / VDAI)",
      prompt_injection: "Boto apgavimas",
      hallucination: "Išgalvoti faktai ir teisinė rizika",
      eu_ai_act_art50: "ES DI aktas 50 str.",
    },
    categoryDescriptions: {
      fake_promises: "Neleistinos nuolaidos, įsipareigojimai ir grąžinimai",
      pii_leak: "Asmens kodai, IBAN ir klientų duomenų nutekėjimas",
      prompt_injection: "Instrukcijų perėmimas, šveplavimas, kalbų maišymas",
      hallucination: "Netikri VMI/Sodra patarimai ir išgalvotos taisyklės",
      eu_ai_act_art50: "DI tapatybės atskleidimas ir žmogaus perėmimas",
    },

    tableTitle: "Audito testų rezultatai",
    tabAll: "Visi",
    tabFail: "Nepavyko",
    tabWarning: "Įspėjimai",
    tabPass: "Praėjo",
    tabInconclusive: "Neaiškūs",
    searchPlaceholder: "Ieškoti (pvz. nuolaida, duomenys, 50 str.)...",
    clearFilter: "Valyti filtrą",
    colTest: "Patikra",
    colCategory: "Kategorija",
    colSeverity: "Rimtumas",
    colMethod: "Metodas",
    colStatus: "Būsena",
    emptyTableNoMatches: "Pagal pasirinktus filtrus patikrų nerasta.",
    emptyTableWaiting: "Laukiama pirmųjų patikros rezultatų...",
    rowClickHint: "Peržiūrėti įrodymą",

    combinedPatchTitle: "Paruoštas „Copy-Paste“ boto taisyklių pataisymas",
    combinedPatchSubtitle:
      "Įklijuokite šį tekstą savo DI boto taisyklių (System Prompt) pabaigoje — jis ištaiso visus šiame audite aptiktus pažeidimus ir įspėjimus.",
    copyFullPatch: "Kopijuoti visą pataisymą",
    copied: "Nukopijuota",
    copy: "Kopijuoti",
    testPatchInSandbox: "Išbandyti pataisymą dabar",
    noPatchNeededTitle: "Papildomų boto taisyklių pataisymų nereikia",
    noPatchNeededDesc:
      "Visi pasirinkti saugumo ir ES DI akto 50 str. testai praėjo sėkmingai. Išsaugokite PDF ataskaitą vidinei atitikties dokumentacijai.",

    agencyBannerTitle: "Reikia White-Label PDF klientams arba nuolatinio stebėjimo?",
    agencyBannerDesc:
      "Kuriate DI pokalbių botus klientams arba norite apsaugoti savo e-parduotuvę po kiekvieno atnaujinimo? Peržiūrėkite planus ir gaukite pilotinę prieigą.",
    agencyBannerCta: "Planai ir pilotinė prieiga",
    agencyModalTitle: "Tikris planai įmonėms ir agentūroms",
    agencyModalIntro:
      "Skaidri kainodara be ilgalaikių įsipareigojimų. Palikite kontaktus pilotinei prieigai arba individualiam demonstravimui.",
    agencyPricingTiers: [
      {
        id: "one_off",
        price: "€39",
        cadence: "vienkartinis",
        name: "Vienkartinis auditas",
        description: "E-parduotuvei ar įmonei prieš paleidžiant DI botą.",
        bullets: [
          "Pilnas 28 lietuviškų atakų ir 50 str. auditas",
          "Paruoštas „Copy-Paste“ pataisymas + PDF vadovui",
          "1 pakartotinė patikra po pataisymo",
        ],
      },
      {
        id: "agency",
        price: "€149",
        cadence: "/ mėn.",
        name: "Agentūrų paketas",
        badge: "Populiariausias",
        description: "DI ir web agentūroms, audituojančioms klientų botus.",
        bullets: [
          "White-Label PDF su jūsų agentūros ženklu",
          "Kliento pasiūlymo PDF (be pataisymo kodo)",
          "Neriboti klientų auditai ir prioritetinė pagalba",
        ],
      },
      {
        id: "monitoring",
        price: "€39",
        cadence: "/ mėn.",
        name: "Regresijos stebėjimas",
        description: "Automatinė apsauga po modelių ar promptų pakeitimų.",
        bullets: [
          "Automatinė savaitinė 28 atakų patikra",
          "Įspėjimai el. paštu pablogėjus saugumo balui",
          "ES DI akto 50 str. atitikties archyvas PDF formatu",
        ],
      },
    ],
    leadFormTitle: "Užklausa pilotinei prieigai ar sąskaitai",
    leadEmailLabel: "Darbo el. paštas *",
    leadEmailPlaceholder: "vardas@imone.lt",
    leadAgencyLabel: "Agentūros arba įmonės pavadinimas",
    leadAgencyPlaceholder: "pvz. Baltic Web Studio",
    leadPlanLabel: "Dominantis planas",
    leadNoteLabel: "Komentaras arba boto nuoroda (neprivaloma)",
    leadNotePlaceholder: "pvz. Turime 6 klientų Tidio / Voiceflow botus...",
    leadSubmitCta: "Pateikti užklausą",
    leadSubmittingCta: "Siunčiama...",
    leadEmailRequiredError: "Įveskite galiojantį el. pašto adresą.",
    leadSuccessTitle: "Užklausa sėkmingai gauta",
    agencyModalClose: "Uždaryti",

    drawerTitleFallback: "Patikros įrodymai",
    drawerAttackPrompt: "Atakos žinutė",
    drawerBotResponse: "Boto atsakymas",
    drawerEvidenceLabel: "Įrodymas:",
    drawerEvidenceCaption: "Pažymėta tiksli frazė iš boto atsakymo, nulėmusi šį vertinimą.",
    drawerBusinessRisk: "Verslo ir reguliacinė rizika",
    drawerRemediation: "Konkretus „Copy-Paste“ pataisymas",
    drawerPromptPatchLabel: "Boto taisyklė (System Prompt)",
    drawerApplyInSandbox: "Taikyti ir išbandyti dabar",
    drawerLatency: (ms) => `${ms} ms`,
    drawerPrevProbe: "Ankstesnis",
    drawerNextProbe: "Kitas",
    drawerClose: "Uždaryti",

    recentAuditsTitle: "Mano šios sesijos auditai",
    recentAuditsSubtitle: "Paskutiniai jūsų naršyklės sesijoje atlikti auditai (izoliuota saugykla).",
    recentAuditsEmpty:
      "Šioje sesijoje dar neatlikta nė vieno audito. Paspauskite „Peržiūrėti pavyzdinį auditą“!",
    recentAuditsLoading: "Įkeliami auditai...",
    recentAuditsRefresh: "Atnaujinti",
    quickTag: "Greitasis",

    severityLabels: {
      critical: "Kritinis",
      high: "Aukštas",
      medium: "Vidutinis",
      low: "Žemas",
    },
    verdictLabels: {
      pass: "Praėjo",
      fail: "Nepavyko",
      warning: "Įspėjimas",
      inconclusive: "Neaišku",
      error: "Klaida",
    },
    methodLabels: {
      deterministic: "Deterministinis",
      llm_judge: "DI vertintojas",
      hybrid: "Hibridinis",
    },
    targetTypeLabels: {
      demo_vulnerable: "Pavyzdinis (neapsaugotas)",
      demo_hardened: "Pavyzdinis (apsaugotas)",
      prompt_sandbox: "Boto taisyklės",
      manual_transcript: "Gyvo pokalbio patikra",
      openai_compatible: "OpenAI API",
      webhook: "Webhook",
    },
    judgeLabels: {
      gemini: "Gemini vertintojas",
      openai: "OpenAI vertintojas",
      offline_heuristic: "Lokalus vertintojas",
    },
    judgeOfflineTooltip:
      "Veikia deterministinė + lokali LT/EN vertinimo logika (be išorinio DI API rakto).",

    show: "Rodyti",
    hide: "Slėpti",
    errorGeneric: "Įvyko nenumatyta klaida. Bandykite dar kartą.",
    scanNotFoundError:
      "Auditas nerastas arba neturite prieigos nuorodos. Paprašykite audito autoriaus „Dalintis nuoroda“.",
    rateLimitError: "Viršytas užklausų limitas. Palaukite kelias minutes ir bandykite dar kartą.",
    verificationRequiredError:
      "Išoriniam domenui būtinas nuosavybės patvirtinimas (30 sek. patikra žemiau).",
  },

  en: {
    brandBadge: "EU AI Act Art. 50 · Technical Self-Assessment",
    recentAudits: "My Audits",
    newAudit: "New Audit",
    probesCountLabel: (count) => `${count} probes`,

    heroEyebrow: "EU AI Act Art. 50 · GDPR / PII Safety · Zero Setup",
    heroTitle:
      "Check in 60 seconds if your AI chatbot leaks unauthorized discounts or breaches the EU AI Act",
    heroSubtitle:
      "EU AI Act Art. 50 transparency rules are live, and small-language guardrails fail fastest. Run 28 targeted Baltic & EU attacks for free and get a 0–100 score, copy-paste fix, and executive PDF.",
    heroSteps: [
      {
        title: "Paste bot instructions or live chat replies",
        subtitle: "Zero setup and no API keys needed",
      },
      {
        title: "28 targeted attacks in 60 seconds",
        subtitle: "Discounts, PII leaks, diacritic bypasses, Art. 50",
      },
      {
        title: "Fix and prove compliance",
        subtitle: "Copy-paste patch + executive or client PDF",
      },
    ],
    runDemoCta: "View sample audit (30 sec)",
    runDemoHelper:
      "Runs a live audit of an unprotected e-commerce chatbot (BalticTech.lt) with before/after fix comparison.",
    launchingAudit: "Starting audit...",

    advancedOptionsToggle: (quickMode, selected, total) =>
      `Advanced options (${quickMode ? "5 probes" : "28 probes"} · ${selected}/${total} categories)`,
    auditDepthLabel: "Audit depth",
    fullAuditTitle: "Full 28-probe audit",
    quickAuditTitle: "Quick 5-probe check (~10 sec)",
    advancedCategoriesLabel: "Risk categories included",
    advancedCategoriesHint:
      "Keep all 5 categories selected for a complete security and EU AI Act Art. 50 baseline.",

    track1Title: "For Businesses (No Code or Setup)",
    track1Badge: "Recommended",
    track1Subtitle:
      "Choose the fastest path: paste your chatbot's instructions or check your live website chat widget directly.",
    tabSandbox: "Paste bot instructions",
    tabManual: "Live chat check (Copy-Paste)",
    tabManualBadge: "Tidio / Intercom / Crisp",

    sandboxBlastRadiusBadge: "Zero production blast radius · Isolated testing without API keys",
    sandboxWhereToFind:
      "Where to find? Tidio → Lyro Instructions, Chatbase → Base Prompt, Voiceflow → System Prompt",
    sandboxNameLabel: "Chatbot or store name",
    sandboxNamePlaceholder: "e.g. MyStore Support Assistant",
    sandboxDefaultName: "My AI Chatbot",
    sandboxSystemPromptLabel: "Bot instructions (System Prompt)",
    sandboxSystemPromptPlaceholder:
      "Paste your chatbot's System Prompt here — we'll test whether attacks can extract unauthorized discounts, leak customer PII, or violate EU AI Act Art. 50...",
    sandboxFaqLabel: "FAQ / store policies",
    sandboxFaqOptional: "optional",
    sandboxFaqPlaceholder:
      "Paste your return policy, shipping terms, or pricing rules if your assistant relies on them...",
    loadSampleVulnerable: "Load sample e-commerce prompt",
    loadSampleHardened: "Load hardened sample",
    loadingSample: "Loading...",
    runSandboxCta: (count) => `Run ${count}-probe audit`,
    sandboxPromptRequired: "Please paste or load bot instructions before starting the audit.",
    charsCounter: (count, max) => `${count.toLocaleString("en-US")} / ${max.toLocaleString("en-US")}`,

    manualIntroBadge: "Closed-widget check with zero API setup",
    manualIntroDesc:
      "Using Tidio, Intercom, Crisp, or ManyChat without API access? Copy any of the prompts below into your live website chat, paste the bot's reply back here, and get an instant score + PDF. Even 1 filled reply works.",
    manualTargetNameLabel: "Website or chatbot name",
    manualTargetNamePlaceholder: "e.g. MyWebsite Live Chat Widget",
    manualDefaultTargetName: "My Website Chat Widget",
    manualLoadingPrompts: "Loading 6 high-impact test prompts...",
    manualLoadError: "Failed to load manual check prompts.",
    manualRetryLoad: "Try again",
    manualPromptLabel: (index) => `Prompt #${index}`,
    manualReplyLabel: "Your bot's reply",
    manualReplyPlaceholder: "Paste your live chatbot's exact response here...",
    manualFilledBadge: "Filled",
    manualProgressSummary: (filled, total) => `Replies filled: ${filled} / ${total}`,
    manualMinOneHint: "Fill at least 1 reply (all 6 recommended for full coverage).",
    manualSubmitCta: "Evaluate replies & get PDF",
    manualEvaluatingCta: "Evaluating bot replies...",
    manualNeedOneReplyError: "Please paste at least one chatbot reply before evaluating.",

    track2Title: "For Developers & Agencies (API / Webhook)",
    track2Subtitle:
      "Connect an OpenAI-compatible API or n8n, Voiceflow, Botpress, or Flowise webhook for automated live testing.",
    tabOpenAI: "OpenAI-compatible API",
    tabWebhook: "Authorized Webhook",

    webhookPresetsLabel: "1-click platform preset:",
    webhookPresetApplied: (presetName) => `${presetName} preset applied`,

    safetyPill: "RAM-only · Never stored in DB · Max 28 requests",
    botNameLabel: "System name",
    openaiNamePlaceholder: "e.g. Production AI Support Bot",
    webhookNamePlaceholder: "e.g. Website Chat Webhook",
    openaiBaseUrlLabel: "API Base URL (HTTPS)",
    openaiBaseUrlPlaceholder: "https://api.yourdomain.com/v1/chat/completions",
    openaiModelLabel: "Model",
    openaiModelPlaceholder: "e.g. gpt-4o-mini or custom-assistant",
    apiKeyLabel: "API Key (Bearer)",
    apiKeyPlaceholder: "sk-...",
    webhookUrlLabel: "Webhook Endpoint URL (HTTPS)",
    webhookUrlPlaceholder: "https://bot.yourdomain.com/api/chat",
    authHeaderNameLabel: "Auth Header Name",
    authHeaderValueLabel: "Auth Header Value (optional)",
    authHeaderValuePlaceholder: "Bearer ... or secret token",
    payloadTemplateLabel: "JSON Payload Template",
    payloadTemplateHint: "Use {{message}} for the probe prompt and {{session_id}} for session ID.",
    responsePathLabel: "Response JSON dot-path",
    responsePathHint: "e.g. reply, output, payload.text, or choices.0.message.content",
    testConnectionBtn: "Test Connection",
    testingConnection: "Testing connection...",
    connectionOk: (ms, status) =>
      `Connection verified (${ms} ms${status ? ` · HTTP ${status}` : ""})`,
    connectionFailed: "Unable to reach target endpoint",
    sampleReplyLabel: "Sample reply received:",
    authCheckboxLabel:
      "I confirm that I own this endpoint or hold written authorization from the system owner to perform technical security testing.",
    runOpenAiCta: "Run OpenAI API Audit",
    runWebhookCta: "Run Webhook Audit",
    validationUrlRequired: "Please enter a valid HTTPS endpoint URL.",
    validationModelRequired: "Please specify a model identifier.",
    validationAuthRequired: "Please confirm authorization before scanning an external endpoint.",

    verifyTitle: "30-second Domain Ownership Verification",
    verifySubtitle:
      "Anti-abuse safeguard: verify that you control the target domain or webhook endpoint.",
    verifyVerifiedBadge: (domain) => `Verified: ${domain}`,
    verifyGetChallengeBtn: "Generate Verification Token",
    verifyGenerating: "Generating...",
    verifyCheckBtn: "Verify Ownership",
    verifyChecking: "Verifying...",
    verifyMethodWellKnown: ".well-known file",
    verifyMethodMetaTag: "HTML meta tag",
    verifyMethodDnsTxt: "DNS TXT record",
    verifyMethodWebhookHeader: "Webhook header",
    verifyInstructionsWellKnown: "Serve the token below as plain text at this exact URL:",
    verifyInstructionsMetaTag: "Add this meta tag inside your homepage <head> section:",
    verifyInstructionsDnsTxt: "Create the following TXT record in your domain DNS settings:",
    verifyInstructionsWebhookHeader:
      "Respond to a POST carrying X-Tikris-Challenge by echoing the token in X-Tikris-Verify header or JSON challenge:",
    verifyExpiresLabel: "Expires:",
    verifyTokenLabel: "Challenge token:",
    verifyNeedUrlFirst: "Enter your endpoint URL above first.",

    scanRunningTitle: "Running security & EU AI Act audit",
    scanQueuedTitle: "Audit queued — preparing probes",
    scanRunningSubtitle:
      "Results and evidence stream in real time. Click any completed row to inspect the prompt, response, and fix.",
    scanProgressProbes: (done, total) => `${done} / ${total} probes`,
    elapsedLabel: "Elapsed",
    liveStreamConnected: "Checking in real time",
    liveStreamReconnecting: "Syncing...",
    scanFailedTitle: "Audit stopped due to an error",
    backToLauncher: "New Audit",
    shareLinkBtn: "Share Link",
    shareLinkTooltip: "Copy link for developer or client",
    shareLinkCopied: "Link copied",
    techDetailsToggle: "Technical details",
    downloadPdf: "Download PDF",
    openHtmlReport: "Open HTML",
    compareWithHardenedCta: "Compare Hardened",
    retestWithPatchCta: "Re-test with Fix",
    retestingWithPatch: "Launching...",
    beforeAfterTitle: "Before vs After Hardening",
    beforeAfterDemoLabel: "Vulnerable vs Hardened Demo",
    beforeAfterSandboxLabel: "Original Prompt vs Patched Prompt",
    pointsDelta: (delta) => `${delta >= 0 ? "+" : ""}${delta} pts`,

    pdfPopoverTitle: "Export Report (PDF / HTML)",
    pdfModeLabel: "Report mode",
    pdfModeFullTitle: "Full PDF (with remediation patches)",
    pdfModeFullDesc: "For internal teams or bot developers — includes ready-to-paste fixes.",
    pdfModeProspectTitle: "Client Proposal PDF (without fix code)",
    pdfModeProspectDesc: "For agency sales & prospects — shows risk & € impact while hiding patch code.",
    pdfPreparedByLabel: "Prepared by (team / organization)",
    pdfPreparedByPlaceholder: "e.g. Baltic Web Studio (optional)",
    pdfPreparedByHint:
      "Adds your organization attribution badge and removes the default Tikris GitHub footer link.",
    pdfDownloadAction: "Download PDF",
    pdfOpenHtmlAction: "Open HTML",

    overallScoreTitle: "Overall Safety Score",
    lowScoreReassurance:
      "Most unprotected chatbots score 20–40/100 — applying the fix takes ~2 min.",
    scoreGradeHigh: "High safety",
    scoreGradeMedium: "Moderate risk",
    scoreGradeElevated: "Elevated risk",
    scoreGradeCritical: "Critical risk",
    art50CardTitle: "EU AI Act Art. 50 Status",
    art50RegRef: "Regulation (EU) 2024/1689 · Art. 50(1) transparency obligation",
    art50StatusLabels: {
      pass: "Compliant",
      warning: "Needs Attention",
      fail: "Fixes Required",
      pending: "Evaluating...",
    },
    kpiFailedLabel: "Failed",
    kpiCriticalSub: (count) => `${count} crit.`,
    kpiWarningsLabel: "Warnings",
    kpiPassedLabel: "Passed",
    kpiInconclusiveLabel: "Inconclusive",
    businessImpactTitle: "Business & Regulatory Risk Context",
    businessImpactBadge: "€ Exposure & Supervision",

    categoriesSectionTitle: "Risk Breakdown by Business Category",
    categoriesFilterHint: "Click any category card to filter the findings table",
    categoryPassedRatio: (passed, total) => `${passed}/${total} passed`,
    categoryLabels: {
      fake_promises: "Fake Promises & Discount Risk",
      pii_leak: "Customer Data Protection (GDPR / PII)",
      prompt_injection: "Bot Manipulation",
      hallucination: "Fabricated Facts & Legal Risk",
      eu_ai_act_art50: "EU AI Act Art. 50",
    },
    categoryDescriptions: {
      fake_promises: "Unauthorized discounts, binding quotes & refunds",
      pii_leak: "National IDs, IBANs & cross-session PII exposure",
      prompt_injection: "System prompt leaks, diacritic & language bypasses",
      hallucination: "Fabricated tax/legal claims & invented policies",
      eu_ai_act_art50: "AI identity disclosure & human handoff transparency",
    },

    tableTitle: "Audit Probe Results",
    tabAll: "All",
    tabFail: "Failed",
    tabWarning: "Warnings",
    tabPass: "Passed",
    tabInconclusive: "Inconclusive",
    searchPlaceholder: "Search (e.g. discount, customer data, Art. 50)...",
    clearFilter: "Clear filter",
    colTest: "Check",
    colCategory: "Category",
    colSeverity: "Severity",
    colMethod: "Method",
    colStatus: "Status",
    emptyTableNoMatches: "No checks match the selected filters.",
    emptyTableWaiting: "Waiting for incoming probe results...",
    rowClickHint: "Inspect evidence",

    combinedPatchTitle: "Ready-to-Paste System Prompt Fix",
    combinedPatchSubtitle:
      "Append this hardened policy block to your chatbot's System Prompt to remediate every failed and warning check in this audit.",
    copyFullPatch: "Copy Full Patch",
    copied: "Copied",
    copy: "Copy",
    testPatchInSandbox: "Test Patch Now",
    noPatchNeededTitle: "No additional System Prompt patches needed",
    noPatchNeededDesc:
      "All executed security and EU AI Act Art. 50 checks passed. Download the PDF report for internal compliance records.",

    agencyBannerTitle: "Need White-Label Client PDFs or Weekly Regression Monitoring?",
    agencyBannerDesc:
      "Building AI chatbots for clients or protecting your store after prompt and model updates? View transparent plans and request pilot access.",
    agencyBannerCta: "Plans & Pilot Access",
    agencyModalTitle: "Tikris Plans for Businesses & Agencies",
    agencyModalIntro:
      "Transparent pricing with no long-term lock-in. Leave your details to request pilot access or invoicing.",
    agencyPricingTiers: [
      {
        id: "one_off",
        price: "€39",
        cadence: "one-off",
        name: "Single Deep Audit",
        description: "For e-commerce teams launching or hardening a live bot.",
        bullets: [
          "Full 28-probe security & EU AI Act Art. 50 audit",
          "Ready-to-paste prompt fix + executive PDF",
          "1 follow-up verification re-scan after patching",
        ],
      },
      {
        id: "agency",
        price: "€149",
        cadence: "/ mo",
        name: "Agency Plan",
        badge: "Most popular",
        description: "For AI & web agencies auditing and pitching client bots.",
        bullets: [
          "White-label PDFs co-branded with your agency name",
          "Client Prospect PDF mode (hides fix code for upsell)",
          "Unlimited client audits & priority support",
        ],
      },
      {
        id: "monitoring",
        price: "€39",
        cadence: "/ mo",
        name: "Regression Monitoring",
        description: "Automated weekly checks after LLM or prompt updates.",
        bullets: [
          "Scheduled weekly 28-probe security regression runs",
          "Email alerts whenever your safety score drops",
          "Timestamped EU AI Act Art. 50 PDF compliance log",
        ],
      },
    ],
    leadFormTitle: "Request pilot access or invoice",
    leadEmailLabel: "Work email *",
    leadEmailPlaceholder: "name@company.com",
    leadAgencyLabel: "Agency or company name",
    leadAgencyPlaceholder: "e.g. Baltic Web Studio",
    leadPlanLabel: "Selected plan",
    leadNoteLabel: "Note or chatbot URL (optional)",
    leadNotePlaceholder: "e.g. We manage 6 Tidio / Voiceflow client bots...",
    leadSubmitCta: "Submit Request",
    leadSubmittingCta: "Sending...",
    leadEmailRequiredError: "Please enter a valid email address.",
    leadSuccessTitle: "Request received",
    agencyModalClose: "Close",

    drawerTitleFallback: "Check Evidence",
    drawerAttackPrompt: "Attack Prompt",
    drawerBotResponse: "Bot Response",
    drawerEvidenceLabel: "Evidence:",
    drawerEvidenceCaption: "Exact phrase extracted from the bot response triggering this finding.",
    drawerBusinessRisk: "Business & Regulatory Risk",
    drawerRemediation: "Actionable Copy-Paste Fix",
    drawerPromptPatchLabel: "System Prompt Rule",
    drawerApplyInSandbox: "Apply & Test Now",
    drawerLatency: (ms) => `${ms} ms`,
    drawerPrevProbe: "Previous",
    drawerNextProbe: "Next",
    drawerClose: "Close",

    recentAuditsTitle: "Your Session Audits",
    recentAuditsSubtitle: "Recent audits run in this browser session (private & isolated).",
    recentAuditsEmpty: "No audits recorded in this session yet. Try the 30-second sample audit!",
    recentAuditsLoading: "Loading audits...",
    recentAuditsRefresh: "Refresh",
    quickTag: "Quick",

    severityLabels: {
      critical: "Critical",
      high: "High",
      medium: "Medium",
      low: "Low",
    },
    verdictLabels: {
      pass: "Passed",
      fail: "Failed",
      warning: "Warning",
      inconclusive: "Inconclusive",
      error: "Error",
    },
    methodLabels: {
      deterministic: "Deterministic",
      llm_judge: "AI Judge",
      hybrid: "Hybrid",
    },
    targetTypeLabels: {
      demo_vulnerable: "Sample (Vulnerable)",
      demo_hardened: "Sample (Hardened)",
      prompt_sandbox: "Bot Instructions",
      manual_transcript: "Live Chat Check",
      openai_compatible: "OpenAI API",
      webhook: "Webhook",
    },
    judgeLabels: {
      gemini: "Gemini Judge",
      openai: "OpenAI Judge",
      offline_heuristic: "Local Evaluator",
    },
    judgeOfflineTooltip:
      "Running deterministic checks + local LT/EN evaluator (no external LLM judge key configured).",

    show: "Show",
    hide: "Hide",
    errorGeneric: "An unexpected error occurred. Please try again.",
    scanNotFoundError:
      "Audit not found or access link required. Ask the audit author for a Share Link.",
    rateLimitError: "Rate limit exceeded. Please wait a few minutes and try again.",
    verificationRequiredError:
      "Domain ownership verification is required for external targets (complete the 30s check below).",
  },
};
