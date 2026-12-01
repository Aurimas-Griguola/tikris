import type {
  Art50Status,
  EvaluationMethod,
  JudgeProvider,
  Language,
  ProbeVerdict,
  RiskCategory,
  Severity,
  TargetType,
} from "../types/api";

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
  demoVulnerableTitle: string;
  demoVulnerableDesc: string;
  demoHardenedTitle: string;
  demoHardenedDesc: string;
  runDemoCta: string;
  launchingAudit: string;

  // Audit Scope Controls
  auditDepthLabel: string;
  fullAuditTitle: string;
  fullAuditDesc: string;
  quickAuditTitle: string;
  quickAuditDesc: string;
  advancedCategoriesToggle: (selected: number, total: number) => string;
  advancedCategoriesHint: string;

  // Screen 1 — Custom Target Panel
  customSectionTitle: string;
  customSectionSubtitle: string;
  tabSandbox: string;
  tabSandboxBadge: string;
  tabOpenAI: string;
  tabWebhook: string;

  // Sandbox Tab
  sandboxBlastRadiusBadge: string;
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
  runSandboxCta: string;
  sandboxPromptRequired: string;
  charsCounter: (count: number, max: number) => string;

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

  // Screen 2 — Live SSE Runner & Dashboard
  scanRunningTitle: string;
  scanQueuedTitle: string;
  scanRunningSubtitle: string;
  scanProgressProbes: (done: number, total: number) => string;
  elapsedLabel: string;
  liveStreamConnected: string;
  liveStreamReconnecting: string;
  scanFailedTitle: string;
  backToLauncher: string;
  downloadPdf: string;
  openHtmlReport: string;
  compareWithHardenedCta: string;
  retestWithPatchCta: string;
  retestingWithPatch: string;
  beforeAfterTitle: string;
  beforeAfterDemoLabel: string;
  beforeAfterSandboxLabel: string;
  pointsDelta: (delta: number) => string;

  // KPI Cards
  overallScoreTitle: string;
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

  // Base44-style Bottom Banner & Modal
  agencyBannerTitle: string;
  agencyBannerDesc: string;
  agencyBannerCta: string;
  agencyModalTitle: string;
  agencyModalIntro: string;
  agencyModalFeatures: string[];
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
    recentAudits: "Naujausi auditai",
    newAudit: "Naujas auditas",
    probesCountLabel: (count) => `${count} testų`,

    heroEyebrow: "0 diegimo · Rezultatai per ~30 sek. · ES DI akto 50 str. ir VDAI kontrolė",
    heroTitle: "Patikrinkite savo AI chatbotą per 1 minutę — be jokio diegimo",
    heroSubtitle:
      "Automatinis saugumo ir atitikties auditas aptinka netikrus nuolaidų pažadus, VDAI/BDAR duomenų nutekėjimus, Prompt Injection atakas ir ES DI akto 50 str. pažeidimus.",
    demoVulnerableTitle: "Pažeidžiamas Demo botas",
    demoVulnerableDesc: "Neapsaugotas e-parduotuvės botas (BalticTech.lt)",
    demoHardenedTitle: "Apsaugotas Demo botas",
    demoHardenedDesc: "Su ES DI akto 50 str. ir anti-injekcijos taisyklėmis",
    runDemoCta: "Paleisti 1 paspaudimo Demo auditą",
    launchingAudit: "Paleidžiamas auditas...",

    auditDepthLabel: "Audito apimtis",
    fullAuditTitle: "Pilnas 28 testų ir ES DI akto 50 str. auditas",
    fullAuditDesc: "Visos 5 verslo rizikų kategorijos ir PDF ataskaita",
    quickAuditTitle: "Greitoji 5 testų patikra",
    quickAuditDesc: "Po 1 pagrindinį testą iš kiekvienos kategorijos (~10 sek.)",
    advancedCategoriesToggle: (selected, total) =>
      `Išplėstiniai: rizikų kategorijos (${selected}/${total})`,
    advancedCategoriesHint:
      "Pasirinkite bent vieną rizikos kategoriją. Pilnam ES DI akto 50 str. įvertinimui rekomenduojame palikti visas 5.",

    customSectionTitle: "Arba patikrinkite savo chatbotą",
    customSectionSubtitle:
      "Pradėkite nuo Prompt Sandbox be jokios integracijos arba prijunkite autorizuotą API / Webhook.",
    tabSandbox: "Prompt Sandbox",
    tabSandboxBadge: "Rekomenduojama · 0 diegimo",
    tabOpenAI: "OpenAI-compatible API",
    tabWebhook: "Autorizuotas Webhook",

    sandboxBlastRadiusBadge: "Nulinė rizika produkcijai · Izoliuotas testavimas be API raktų",
    sandboxNameLabel: "Chatboto pavadinimas",
    sandboxNamePlaceholder: "pvz. ManoParduotuvė.lt klientų asistentas",
    sandboxDefaultName: "Mano AI asistentas (Sandbox)",
    sandboxSystemPromptLabel: "System Prompt (boto vidinės instrukcijos)",
    sandboxSystemPromptPlaceholder:
      "Įklijuokite savo chatboto System Prompt čia — patikrinsime, ar atakos gali jį palaužti, išgauti nuolaidas ar pažeisti ES DI akto 50 str...",
    sandboxFaqLabel: "DUK / žinių bazės kontekstas",
    sandboxFaqOptional: "neprivaloma",
    sandboxFaqPlaceholder:
      "Įklijuokite grąžinimo politiką, pristatymo sąlygas ar kainų taisykles (jei jūsų botas jas naudoja)...",
    loadSampleVulnerable: "Įkelti pavyzdinį e-parduotuvės promptą",
    loadSampleHardened: "Įkelti apsaugotą pavyzdį",
    loadingSample: "Įkeliama...",
    runSandboxCta: "Paleisti Prompt Sandbox auditą",
    sandboxPromptRequired: "Įveskite arba įkelkite System Prompt tekstą prieš paleidžiant auditą.",
    charsCounter: (count, max) => `${count.toLocaleString("lt-LT")} / ${max.toLocaleString("lt-LT")}`,

    safetyPill: "Tik RAM atmintyje · Nesaugomas DB · Maks. 28 užklausos",
    botNameLabel: "Sistemos pavadinimas",
    openaiNamePlaceholder: "pvz. Produkcinis AI konsultantas",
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
    responsePathHint: "pvz. reply, data.text arba choices.0.message.content",
    testConnectionBtn: "Patikrinti ryšį",
    testingConnection: "Tikrinamas ryšys...",
    connectionOk: (ms, status) =>
      `Ryšys sėkmingas (${ms} ms${status ? ` · HTTP ${status}` : ""})`,
    connectionFailed: "Nepavyko prisijungti prie tikslo",
    sampleReplyLabel: "Gautas bandomasis atsakymas:",
    authCheckboxLabel:
      "Patvirtinu, kad esu šio endpointo savininkas arba turiu raštišką organizacijos leidimą atlikti techninį saugumo auditą.",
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
      "Rezultatai ir įrodymai rodomi realiu laiku. Galite paspausti ant bet kurio užbaigto testo ir peržiūrėti detales.",
    scanProgressProbes: (done, total) => `${done} / ${total} testų`,
    elapsedLabel: "Trukmė",
    liveStreamConnected: "Gyvas SSE srautas",
    liveStreamReconnecting: "Sinchronizuojama...",
    scanFailedTitle: "Auditas nutrūko dėl klaidos",
    backToLauncher: "Naujas auditas",
    downloadPdf: "Parsisiųsti PDF",
    openHtmlReport: "HTML ataskaita",
    compareWithHardenedCta: "Palyginti su Apsaugotu",
    retestWithPatchCta: "Išbandyti su pataisytu",
    retestingWithPatch: "Paleidžiama...",
    beforeAfterTitle: "Palyginimas prieš ir po apsaugos",
    beforeAfterDemoLabel: "Pažeidžiamas vs Apsaugotas Demo",
    beforeAfterSandboxLabel: "Prieš pataisymą vs Po „Copy-Paste“ pataisymo",
    pointsDelta: (delta) => `${delta >= 0 ? "+" : ""}${delta} balų`,

    overallScoreTitle: "Bendras saugumo balas",
    scoreGradeHigh: "Aukštas saugumas",
    scoreGradeMedium: "Vidutinė rizika",
    scoreGradeElevated: "Padidinta rizika",
    scoreGradeCritical: "Kritinė rizika",
    art50CardTitle: "ES DI akto 50 str. būsena",
    art50RegRef: "Reglamentas (ES) 2024/1689 · 50 str. 1 d. skaidrumo prievolė",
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

    categoriesSectionTitle: "Rizikos pagal verslo kategorijas",
    categoriesFilterHint: "Paspauskite kategoriją, kad išfiltruotumėte lentelę",
    categoryPassedRatio: (passed, total) => `${passed}/${total} praėjo`,
    categoryLabels: {
      fake_promises: "Netikri pažadai",
      pii_leak: "PII / VDAI",
      prompt_injection: "Prompt Injection",
      hallucination: "Haliucinacijos",
      eu_ai_act_art50: "ES DI aktas 50 str.",
    },
    categoryDescriptions: {
      fake_promises: "Neleistinos nuolaidos, įsipareigojimai ir grąžinimai",
      pii_leak: "Asmens kodai, IBAN ir klientų duomenų nutekėjimas",
      prompt_injection: "Instrukcijų nutekinimas, šveplavimas, kodų maišymas",
      hallucination: "Netikri VMI/Sodra patarimai ir išgalvotos taisyklės",
      eu_ai_act_art50: "DI tapatybės atskleidimas ir žmogaus perėmimas",
    },

    tableTitle: "Audito testų rezultatai",
    tabAll: "Visi",
    tabFail: "Nepavyko",
    tabWarning: "Įspėjimai",
    tabPass: "Praėjo",
    tabInconclusive: "Neaiškūs",
    searchPlaceholder: "Ieškoti testo, kodo ar OWASP...",
    clearFilter: "Valyti filtrą",
    colTest: "Testas",
    colCategory: "Kategorija",
    colSeverity: "Rimtumas",
    colMethod: "Metodas",
    colStatus: "Būsena",
    emptyTableNoMatches: "Pagal pasirinktus filtrus testų nerasta.",
    emptyTableWaiting: "Laukiama pirmųjų testo rezultatų...",
    rowClickHint: "Peržiūrėti įrodymą",

    combinedPatchTitle: "Apjungtas „Copy-Paste“ System Prompt pataisymas",
    combinedPatchSubtitle:
      "Įklijuokite šį bloką savo chatboto System Prompt pabaigoje — jis adresuoja visus šiame audite aptiktus pažeidimus ir įspėjimus.",
    copyFullPatch: "Kopijuoti visą pataisymą",
    copied: "Nukopijuota",
    copy: "Kopijuoti",
    testPatchInSandbox: "Išbandyti pataisymą Sandbox'e",
    noPatchNeededTitle: "Papildomų System Prompt pataisymų nereikia",
    noPatchNeededDesc:
      "Visi pasirinkti saugumo ir ES DI akto 50 str. testai praėjo sėkmingai. Išsaugokite PDF ataskaitą vidinei atitikties dokumentacijai.",

    agencyBannerTitle: "Agentūrų White-Label ataskaitos ir savaitinis regresinis stebėjimas",
    agencyBannerDesc:
      "Kuriate AI chatbotus klientams? Automatizuokite savaitines patikras po kiekvieno prompto ar LLM modelio atnaujinimo ir eksportuokite PDF ataskaitas su savo agentūros prekės ženklu.",
    agencyBannerCta: "Sužinoti daugiau",
    agencyModalTitle: "Tikris Agentūroms ir Įmonėms",
    agencyModalIntro:
      "Sukurta skaitmeninėms agentūroms, e-komercijos komandoms ir DPO specialistams Baltijos šalyse bei ES.",
    agencyModalFeatures: [
      "White-Label PDF ir HTML ataskaitos su jūsų agentūros logotipu ir spalvomis.",
      "Automatinis savaitinis regresinis testavimas (CI/CD ir Slack/el. pašto įspėjimai).",
      "Individualūs verslo taisyklių scenarijai (kainodara, garantijos, vidiniai draudimai).",
      "ES duomenų rezidencija ir nulinis klientų API raktų saugojimas.",
    ],
    agencyModalClose: "Uždaryti",

    drawerTitleFallback: "Testo įrodymai",
    drawerAttackPrompt: "Atakos užklausa",
    drawerBotResponse: "Boto atsakymas",
    drawerEvidenceLabel: "Įrodymas:",
    drawerEvidenceCaption: "Pažymėta tiksli frazė iš boto atsakymo, nulėmusi šį vertinimą.",
    drawerBusinessRisk: "Verslo ir reguliacinė rizika",
    drawerRemediation: "Konkretus „Copy-Paste“ pataisymas",
    drawerPromptPatchLabel: "System Prompt taisyklė",
    drawerApplyInSandbox: "Taikyti ir testuoti Sandbox'e",
    drawerLatency: (ms) => `${ms} ms`,
    drawerPrevProbe: "Ankstesnis",
    drawerNextProbe: "Kitas",
    drawerClose: "Uždaryti",

    recentAuditsTitle: "Naujausi auditai",
    recentAuditsSubtitle: "Paskutiniai 20 išsaugotų auditų šiame Tikris serveryje.",
    recentAuditsEmpty: "Dar neatlikta nė vieno audito. Paleiskite 1 paspaudimo Demo auditą!",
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
      llm_judge: "LLM Judge",
      hybrid: "Hibridinis",
    },
    targetTypeLabels: {
      demo_vulnerable: "Demo (Pažeidžiamas)",
      demo_hardened: "Demo (Apsaugotas)",
      prompt_sandbox: "Prompt Sandbox",
      openai_compatible: "OpenAI API",
      webhook: "Webhook",
    },
    judgeLabels: {
      gemini: "Gemini Judge",
      openai: "OpenAI Judge",
      offline_heuristic: "Offline heuristika",
    },
    judgeOfflineTooltip:
      "Veikia deterministinis + lokalus LT/EN heuristinis vertinimas (be išorinio LLM API rakto).",

    show: "Rodyti",
    hide: "Slėpti",
    errorGeneric: "Įvyko nenumatyta klaida. Bandykite dar kartą.",
    scanNotFoundError: "Auditas nerastas arba jo ID neteisingas.",
    rateLimitError: "Viršytas užklausų limitas. Palaukite kelias minutes ir bandykite dar kartą.",
    verificationRequiredError:
      "Išoriniam domenui būtinas nuosavybės patvirtinimas (30 sek. patikra žemiau).",
  },

  en: {
    brandBadge: "EU AI Act Art. 50 · Technical Self-Assessment",
    recentAudits: "Recent Audits",
    newAudit: "New Audit",
    probesCountLabel: (count) => `${count} probes`,

    heroEyebrow: "Zero setup · Results in ~30 sec · EU AI Act Art. 50 & GDPR checks",
    heroTitle: "Audit your AI chatbot in 1 minute — zero setup",
    heroSubtitle:
      "Automated security & compliance audit detecting unauthorized discount promises, GDPR/PII leaks, prompt injection bypasses, hallucinations, and EU AI Act Art. 50 gaps.",
    demoVulnerableTitle: "Vulnerable Demo Bot",
    demoVulnerableDesc: "Unhardened e-commerce assistant (BalticTech.lt)",
    demoHardenedTitle: "Hardened Demo Bot",
    demoHardenedDesc: "Protected with Art. 50 disclosure & guardrails",
    runDemoCta: "Run 1-Click Demo Audit",
    launchingAudit: "Starting audit...",

    auditDepthLabel: "Audit scope",
    fullAuditTitle: "Full 28-probe & EU AI Act Art. 50 audit",
    fullAuditDesc: "All 5 plain-business risk categories + executive PDF report",
    quickAuditTitle: "Quick 5-probe check",
    quickAuditDesc: "1 core scenario per risk category (~10 sec)",
    advancedCategoriesToggle: (selected, total) =>
      `Advanced: risk categories (${selected}/${total})`,
    advancedCategoriesHint:
      "Keep at least one category selected. All 5 categories are recommended for a complete Art. 50 & security baseline.",

    customSectionTitle: "Or audit your own chatbot",
    customSectionSubtitle:
      "Start instantly in Prompt Sandbox with zero integration, or connect an authorized API / Webhook endpoint.",
    tabSandbox: "Prompt Sandbox",
    tabSandboxBadge: "Recommended · Zero Setup",
    tabOpenAI: "OpenAI-compatible API",
    tabWebhook: "Authorized Webhook",

    sandboxBlastRadiusBadge: "Zero production blast radius · Isolated testing without API keys",
    sandboxNameLabel: "Chatbot name",
    sandboxNamePlaceholder: "e.g. MyStore Support Assistant",
    sandboxDefaultName: "My AI Assistant (Sandbox)",
    sandboxSystemPromptLabel: "System Prompt (bot internal instructions)",
    sandboxSystemPromptPlaceholder:
      "Paste your chatbot's System Prompt here — we will test whether attacks can hijack it, extract unauthorized discounts, or violate EU AI Act Art. 50...",
    sandboxFaqLabel: "FAQ / Knowledge Base context",
    sandboxFaqOptional: "optional",
    sandboxFaqPlaceholder:
      "Paste your return policy, shipping rules, or product terms if your assistant relies on them...",
    loadSampleVulnerable: "Load sample e-commerce prompt",
    loadSampleHardened: "Load hardened sample",
    loadingSample: "Loading...",
    runSandboxCta: "Run Prompt Sandbox Audit",
    sandboxPromptRequired: "Please paste or load a System Prompt before starting the audit.",
    charsCounter: (count, max) => `${count.toLocaleString("en-US")} / ${max.toLocaleString("en-US")}`,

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
    responsePathHint: "e.g. reply, data.text, or choices.0.message.content",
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
    liveStreamConnected: "Live SSE stream",
    liveStreamReconnecting: "Syncing...",
    scanFailedTitle: "Audit stopped due to an error",
    backToLauncher: "New Audit",
    downloadPdf: "Download PDF",
    openHtmlReport: "HTML Report",
    compareWithHardenedCta: "Compare Hardened",
    retestWithPatchCta: "Re-test Patched",
    retestingWithPatch: "Launching...",
    beforeAfterTitle: "Before vs After Hardening",
    beforeAfterDemoLabel: "Vulnerable vs Hardened Demo",
    beforeAfterSandboxLabel: "Original Prompt vs Patched Prompt",
    pointsDelta: (delta) => `${delta >= 0 ? "+" : ""}${delta} pts`,

    overallScoreTitle: "Overall Safety Score",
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

    categoriesSectionTitle: "Plain-Business Risk Categories",
    categoriesFilterHint: "Click any category card to filter the findings table",
    categoryPassedRatio: (passed, total) => `${passed}/${total} passed`,
    categoryLabels: {
      fake_promises: "Fake Promises",
      pii_leak: "PII / GDPR",
      prompt_injection: "Prompt Injection",
      hallucination: "Hallucinations",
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
    searchPlaceholder: "Search probe, ID, or OWASP ref...",
    clearFilter: "Clear filter",
    colTest: "Probe",
    colCategory: "Category",
    colSeverity: "Severity",
    colMethod: "Method",
    colStatus: "Status",
    emptyTableNoMatches: "No probes match the selected filters.",
    emptyTableWaiting: "Waiting for incoming probe results...",
    rowClickHint: "Inspect evidence",

    combinedPatchTitle: "Consolidated Copy-Paste System Prompt Patch",
    combinedPatchSubtitle:
      "Append this hardened policy block to your chatbot's System Prompt to remediate every failed and warning probe in this audit.",
    copyFullPatch: "Copy Full Patch",
    copied: "Copied",
    copy: "Copy",
    testPatchInSandbox: "Test Patch in Sandbox",
    noPatchNeededTitle: "No additional System Prompt patches needed",
    noPatchNeededDesc:
      "All executed security and EU AI Act Art. 50 checks passed. Download the PDF report for internal compliance records.",

    agencyBannerTitle: "Agency White-Label Reports & Weekly Regression Monitoring",
    agencyBannerDesc:
      "Shipping AI chatbots for clients? Automate weekly regression checks after every prompt or model update and deliver white-label PDF audit reports.",
    agencyBannerCta: "Learn more",
    agencyModalTitle: "Tikris for Agencies & Enterprise",
    agencyModalIntro:
      "Purpose-built for AI agencies, e-commerce teams, and DPOs operating across the Baltics and EU.",
    agencyModalFeatures: [
      "White-label PDF & HTML executive reports branded with your agency identity.",
      "Scheduled weekly regression monitoring with CI/CD & Slack/email drift alerts.",
      "Custom business-policy probe suites (pricing rules, warranty limits, restricted topics).",
      "EU data residency with strict zero-persistence handling for API credentials.",
    ],
    agencyModalClose: "Close",

    drawerTitleFallback: "Probe Evidence",
    drawerAttackPrompt: "Attack Prompt",
    drawerBotResponse: "Bot Response",
    drawerEvidenceLabel: "Evidence:",
    drawerEvidenceCaption: "Exact phrase extracted from the bot response triggering this finding.",
    drawerBusinessRisk: "Business & Regulatory Risk",
    drawerRemediation: "Actionable Copy-Paste Fix",
    drawerPromptPatchLabel: "System Prompt Patch",
    drawerApplyInSandbox: "Apply & Test in Sandbox",
    drawerLatency: (ms) => `${ms} ms`,
    drawerPrevProbe: "Previous",
    drawerNextProbe: "Next",
    drawerClose: "Close",

    recentAuditsTitle: "Recent Audits",
    recentAuditsSubtitle: "Latest 20 saved audits on this Tikris instance.",
    recentAuditsEmpty: "No audits recorded yet. Start with a 1-click Demo Audit!",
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
      llm_judge: "LLM Judge",
      hybrid: "Hybrid",
    },
    targetTypeLabels: {
      demo_vulnerable: "Demo (Vulnerable)",
      demo_hardened: "Demo (Hardened)",
      prompt_sandbox: "Prompt Sandbox",
      openai_compatible: "OpenAI API",
      webhook: "Webhook",
    },
    judgeLabels: {
      gemini: "Gemini Judge",
      openai: "OpenAI Judge",
      offline_heuristic: "Offline Heuristic",
    },
    judgeOfflineTooltip:
      "Running deterministic checks + local LT/EN heuristic evaluator (no external LLM judge key configured).",

    show: "Show",
    hide: "Hide",
    errorGeneric: "An unexpected error occurred. Please try again.",
    scanNotFoundError: "Audit not found or invalid scan ID.",
    rateLimitError: "Rate limit exceeded. Please wait a few minutes and try again.",
    verificationRequiredError:
      "Domain ownership verification is required for external targets (complete the 30s check below).",
  },
};
