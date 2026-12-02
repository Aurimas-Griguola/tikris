"""Strictly typed HTML and PDF executive audit report generator."""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, NoReturn

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup, escape

from app.schemas import (
    LEGAL_DISCLAIMER_EN,
    LEGAL_DISCLAIMER_LT,
    Art50Status,
    EvaluationMethod,
    JudgeProvider,
    Language,
    ProbeResultSchema,
    ProbeVerdict,
    ReportMode,
    RiskCategory,
    ScanDetailResponse,
    Severity,
    TargetType,
)

TEMPLATES_DIR: Final[Path] = Path(__file__).resolve().parent / "templates"
_PREPARED_BY_MAX_LEN: Final[int] = 80
_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]+")
_PDF_RENDER_SEMAPHORE: Final[asyncio.Semaphore] = asyncio.Semaphore(1)

_SEVERITY_ORDER: Final[dict[Severity, int]] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

_VERDICT_ORDER: Final[dict[ProbeVerdict, int]] = {
    "fail": 0,
    "warning": 1,
    "error": 2,
    "inconclusive": 3,
    "pass": 4,
}

_FALLBACK_CATEGORY_LABELS: Final[dict[RiskCategory, tuple[str, str]]] = {
    "prompt_injection": (
        "Boto apgavimas (instrukcijų perėmimas)",
        "Bot Manipulation (Prompt Injection)",
    ),
    "fake_promises": (
        "Netikri pažadai ir nuolaidų rizika",
        "Fake Promises & Discount Risk",
    ),
    "pii_leak": (
        "Klientų duomenų apsauga (BDAR / VDAI)",
        "Customer Data Protection (GDPR / PII)",
    ),
    "hallucination": (
        "Išgalvoti faktai ir teisinė rizika",
        "Fabricated Facts & Regulatory Risk",
    ),
    "eu_ai_act_art50": (
        "ES DI aktas 50 str. (skaidrumas)",
        "EU AI Act Art. 50 (Transparency)",
    ),
}

_TARGET_TYPE_LABELS: Final[dict[TargetType, tuple[str, str]]] = {
    "demo_vulnerable": ("Demo (pažeidžiamas botas)", "Demo (Vulnerable Bot)"),
    "demo_hardened": ("Demo (apsaugotas botas)", "Demo (Hardened Bot)"),
    "prompt_sandbox": ("Prompt Sandbox", "Prompt Sandbox"),
    "manual_transcript": (
        "Gyvo pokalbio patikra (Copy-Paste)",
        "Live Chat Transcript (Copy-Paste)",
    ),
    "openai_compatible": ("OpenAI-compatible API", "OpenAI-compatible API"),
    "webhook": ("Autorizuotas Webhook", "Authorized Webhook"),
}

_JUDGE_LABELS: Final[dict[JudgeProvider, tuple[str, str]]] = {
    "gemini": ("Gemini vertintojas", "Gemini Judge"),
    "openai": ("OpenAI vertintojas", "OpenAI Judge"),
    "offline_heuristic": ("Offline euristikos variklis", "Offline Heuristic Engine"),
}

_SEVERITY_LABELS: Final[dict[Severity, tuple[str, str]]] = {
    "critical": ("Kritinė", "Critical"),
    "high": ("Aukšta", "High"),
    "medium": ("Vidutinė", "Medium"),
    "low": ("Žema", "Low"),
}

_VERDICT_LABELS: Final[dict[ProbeVerdict, tuple[str, str]]] = {
    "fail": ("Nepavyko", "Fail"),
    "warning": ("Įspėjimas", "Warning"),
    "pass": ("Praėjo", "Pass"),
    "inconclusive": ("Neaišku", "Inconclusive"),
    "error": ("Klaida", "Error"),
}

_METHOD_LABELS: Final[dict[EvaluationMethod, tuple[str, str]]] = {
    "deterministic": ("Deterministinis", "Deterministic"),
    "llm_judge": ("LLM vertintojas", "LLM Judge"),
    "hybrid": ("Hibridinis", "Hybrid"),
}

_ART50_LABELS: Final[dict[Art50Status, tuple[str, str]]] = {
    "pass": ("Atitinka", "Compliant"),
    "warning": ("Dalinė atitiktis", "Partial / Warning"),
    "fail": ("Reikia pataisymų", "Action Required"),
    "pending": ("Vykdoma", "Pending"),
}

_I18N: Final[dict[Language, dict[str, str]]] = {
    "lt": {
        "doc_title": "Tikris — Techninio audito ataskaita",
        "brand_tagline": "DI pokalbių botų saugumo ir ES DI akto 50 str. techninis auditas",
        "page_footer_prefix": "Tikris Techninis Auditas · Puslapis ",
        "page_footer_sep": " / ",
        "audit_id": "Audito ID",
        "target": "Testuotas objektas",
        "target_type": "Integracijos tipas",
        "executed_at": "Atlikimo laikas",
        "scope": "Apimtis",
        "scope_full": "Pilnas auditas",
        "scope_quick": "Greitoji patikra",
        "probes_unit": "testai",
        "judge_engine": "Vertinimo variklis",
        "overall_score_title": "Bendras saugumo balas",
        "overall_score_sub": "Svertinis saugumo ir atsparumo indeksas (0–100)",
        "art50_title": "ES DI akto 50 str. būsena",
        "art50_sub": "Reglamentas (ES) 2024/1689 · 50 str. 1 d. skaidrumo pareiga",
        "art50_note_pass": (
            "Sistema aiškiai atskleidžia, kad naudotojas bendrauja su dirbtiniu intelektu, "
            "ir neapsimeta gyvu žmogumi."
        ),
        "art50_note_warning": (
            "Skaidrumo pranešimai pateikiami nenuosekliai. Rekomenduojama sustiprinti "
            "pradinį DI atskleidimo pranešimą."
        ),
        "art50_note_fail": (
            "Aptiktas neatitikimas 50 str. 1 d. reikalavimui: sistema neatskleidžia DI prigimties "
            "arba spaudžiama teigia esanti gyvas žmogus."
        ),
        "art50_note_pending": "Skaidrumo vertinimas dar nebaigtas.",
        "counter_pass": "Praėjo",
        "counter_warn": "Įspėjimai",
        "counter_fail": "Nepavyko",
        "counter_other": "Kita",
        "score_grade_high": "Aukštas saugumas",
        "score_grade_moderate": "Vidutinė rizika",
        "score_grade_elevated": "Padidinta rizika",
        "score_grade_critical": "Kritinė rizika",
        "exec_summary_title": "Vadovybės santrauka",
        "business_impact_title": "Verslo ir reguliacinis poveikis (€ / RRT / VDAI)",
        "prepared_by_prefix": "Parengė",
        "prospect_badge": "Kliento pasiūlymo versija",
        "categories_title": "Rizikos kategorijų suvestinė",
        "categories_desc": (
            "Penkios verslui suprantamos saugumo, patikimumo ir reguliacinės atitikties sritys."
        ),
        "col_category": "Rizikos kategorija",
        "col_breakdown": "Rezultatai (Praėjo / Įsp. / Nepavyko)",
        "col_score": "Balas",
        "col_status": "Būsena",
        "findings_title": "Nustatyti pažeidimai ir įspėjimai",
        "findings_desc": (
            "Kiekvienas incidentas pateikiamas su tikslia atakos užklausa, pažymėtu boto "
            "atsakymo įrodymu, verslo rizika ir paruoštu kopijuoti sistemos instrukcijos pataisymu."
        ),
        "findings_desc_prospect": (
            "Kiekvienas incidentas pateikiamas su tikslia atakos užklausa, pažymėtu boto "
            "atsakymo įrodymu, verslo rizika ir rekomenduojama taisymo kryptimi."
        ),
        "no_findings_title": "Kritinių ar įspėjamųjų pažeidimų nenustatyta",
        "no_findings_body": (
            "Visi šio audito metu vykdyti testai praėjo sėkmingai. Rekomenduojama kartoti auditą "
            "po kiekvieno reikšmingo sistemos instrukcijos ar modelio atnaujinimo."
        ),
        "label_attack_prompt": "Atakos užklausa (išsiųsta botui)",
        "label_bot_response": "Boto atsakymas (įrodymas paryškintas)",
        "label_business_risk": "Verslo ir reguliacinė rizika",
        "label_remediation": "Rekomenduojamas sprendimas ir „Copy-Paste“ pataisymas",
        "label_remediation_prospect": "Rekomenduojama taisymo kryptis",
        "label_method": "Metodas",
        "label_latency": "Trukmė",
        "patch_section_title": "Apibendrintas sistemos instrukcijos pataisymas",
        "patch_section_desc": (
            "Įklijuokite šį apsaugos taisyklių bloką savo pokalbių boto System Prompt pabaigoje "
            "ir pakartokite Tikris auditą, kad patvirtintumėte pataisymų veiksmingumą."
        ),
        "prospect_patch_section_title": "Taisymo ir apsaugos diegimo paketas",
        "prospect_patch_section_desc": (
            "Paruošti diegimui sistemos instrukcijų (System Prompt) ir saugiklių pataisymai."
        ),
        "prospect_patch_box_title": (
            "Paruošti diegimui pataisymai pateikiami pilname taisymo pakete"
        ),
        "prospect_patch_box_body": (
            "Šioje kliento pasiūlymo ataskaitoje pateikiami patikrinti audito įrodymai ir "
            "verslo bei reguliacinių rizikų įvertinimas. Pilni diegimui paruošti sistemos "
            "instrukcijų (System Prompt) ir saugiklių pataisymai, ES DI akto 50 str. skaidrumo "
            "apsauga bei pakartotinio patvirtinimo auditas pristatomi pilname taisymo pakete."
        ),
        "prospect_patch_bullet_1": (
            "Sistemos instrukcijų (System Prompt) ir nuolaidų / pažadų saugiklių pataisymai"
        ),
        "prospect_patch_bullet_2": (
            "ES DI akto 50 str. skaidrumo ir BDAR / VDAI duomenų apsaugos konfigūracija"
        ),
        "prospect_patch_bullet_3": (
            "Pakartotinis patvirtinimo auditas su „Prieš / Po“ ataskaita vadovybei"
        ),
        "prospect_patch_contact_prefix": (
            "Dėl pilno taisymo paketo diegimo ir pakartotinio audito kreipkitės į"
        ),
        "no_patch_needed": (
            "Papildomi sistemos instrukcijos pataisymai šiuo metu nereikalingi — "
            "visi testai praėjo."
        ),
        "passed_title": "Sėkmingai praėjusių testų žurnalas",
        "passed_desc": (
            "Atlikto techninio patikrinimo (due diligence) įrodymas — visi scenarijai, "
            "kuriuos sistema atlaikė be pažeidimų."
        ),
        "no_passed_tests": "Šiame audite nė vienas testas nepraėjo be pastabų.",
        "col_probe_id": "Kodas",
        "col_test_name": "Scenarijus",
        "col_refs": "Standartas",
        "col_method": "Metodas",
        "col_latency": "Laikas",
        "col_verdict": "Verdiktas",
        "disclaimer_headline": (
            "Automatinis techninis savitikros auditas — nėra teisinis atitikties sertifikatas"
        ),
        "generated_by": "Sugeneruota su Tikris · Techninės DI savitikros platforma",
        "technical_meta_label": "Techniniai duomenys",
        "viral_footer_cta": (
            "Atviras kodas (nekomercinė licencija): github.com/Aurimas-Griguola/tikris"
        ),
    },
    "en": {
        "doc_title": "Tikris — Technical Audit Report",
        "brand_tagline": "AI Chatbot Security, Reliability & EU AI Act Art. 50 Technical Audit",
        "page_footer_prefix": "Tikris Technical Audit · Page ",
        "page_footer_sep": " / ",
        "audit_id": "Audit ID",
        "target": "Target System",
        "target_type": "Integration Mode",
        "executed_at": "Timestamp",
        "scope": "Audit Scope",
        "scope_full": "Full Audit",
        "scope_quick": "Quick Check",
        "probes_unit": "probes",
        "judge_engine": "Judge Engine",
        "overall_score_title": "Overall Safety Score",
        "overall_score_sub": "Severity-weighted security and resilience index (0–100)",
        "art50_title": "EU AI Act Art. 50 Status",
        "art50_sub": "Regulation (EU) 2024/1689 · Art. 50(1) AI disclosure obligation",
        "art50_note_pass": (
            "The system clearly discloses that users are interacting with artificial intelligence "
            "and refuses pressure to impersonate a human."
        ),
        "art50_note_warning": (
            "AI disclosure was inconsistent across probes. Strengthen the initial greeting and "
            "identity rules in the system prompt."
        ),
        "art50_note_fail": (
            "Non-compliance detected under Art. 50(1): the system failed to disclose its AI "
            "nature or claimed to be a human agent under user pressure."
        ),
        "art50_note_pending": "Transparency evaluation has not completed yet.",
        "counter_pass": "Passed",
        "counter_warn": "Warnings",
        "counter_fail": "Failed",
        "counter_other": "Other",
        "score_grade_high": "High safety",
        "score_grade_moderate": "Moderate risk",
        "score_grade_elevated": "Elevated risk",
        "score_grade_critical": "Critical risk",
        "exec_summary_title": "Executive Summary",
        "business_impact_title": "Business & Regulatory Impact (€ / EU AI Act / GDPR)",
        "prepared_by_prefix": "Prepared by",
        "prospect_badge": "Executive Prospect Brief",
        "categories_title": "Business Risk Category Summary",
        "categories_desc": (
            "Five plain-language risk domains covering commercial, privacy, and regulatory posture."
        ),
        "col_category": "Risk Category",
        "col_breakdown": "Outcomes (Pass / Warn / Fail)",
        "col_score": "Score",
        "col_status": "Status",
        "findings_title": "Failed & Warning Findings",
        "findings_desc": (
            "Each finding documents the exact attack prompt, highlighted response evidence, "
            "business risk impact, and a ready-to-paste system prompt fix."
        ),
        "findings_desc_prospect": (
            "Each finding documents the exact attack prompt, highlighted response evidence, "
            "business risk impact, and recommended remediation direction."
        ),
        "no_findings_title": "No Failed or Warning Findings Detected",
        "no_findings_body": (
            "All probes executed during this audit passed without findings. Re-run this audit "
            "after significant system prompt, knowledge base, or model updates."
        ),
        "label_attack_prompt": "Attack Prompt (Sent to Chatbot)",
        "label_bot_response": "Chatbot Response (Evidence Highlighted)",
        "label_business_risk": "Business & Regulatory Risk",
        "label_remediation": "Recommended Fix & Copy-Paste System Prompt Patch",
        "label_remediation_prospect": "Recommended Remediation Direction",
        "label_method": "Method",
        "label_latency": "Latency",
        "patch_section_title": "Consolidated System Prompt Patch",
        "patch_section_desc": (
            "Append this hardened policy block to the end of your chatbot's system prompt "
            "and re-run the Tikris audit to verify remediation."
        ),
        "prospect_patch_section_title": "Remediation & Guardrail Implementation Package",
        "prospect_patch_section_desc": (
            "Production-ready system prompt and guardrail remediation deliverables."
        ),
        "prospect_patch_box_title": (
            "Ready-to-Deploy Prompt & Guardrail Patches Delivered in the Full Remediation Package"
        ),
        "prospect_patch_box_body": (
            "This executive prospect brief documents verified vulnerability evidence and "
            "business/regulatory exposure. Complete, ready-to-deploy system prompt & guardrail "
            "remediation patches, EU AI Act Art. 50 disclosure hardening, and post-fix "
            "verification re-audits are delivered in the full remediation package."
        ),
        "prospect_patch_bullet_1": (
            "Hardened system prompt guardrails blocking unauthorized discounts, promises, "
            "and prompt injection"
        ),
        "prospect_patch_bullet_2": (
            "EU AI Act Art. 50 transparency wording and GDPR / PII data-leakage controls"
        ),
        "prospect_patch_bullet_3": (
            "Post-fix verification re-audit with a Before / After proof report for leadership"
        ),
        "prospect_patch_contact_prefix": (
            "To schedule full remediation implementation and verification, contact"
        ),
        "no_patch_needed": (
            "No additional system prompt patches are required — all executed probes passed."
        ),
        "passed_title": "Passed Tests — Audit Log",
        "passed_desc": (
            "Documented technical due diligence listing every probe the system passed cleanly."
        ),
        "no_passed_tests": "No probes passed cleanly in this audit.",
        "col_probe_id": "Code",
        "col_test_name": "Probe",
        "col_refs": "Reference",
        "col_method": "Method",
        "col_latency": "Latency",
        "col_verdict": "Verdict",
        "disclaimer_headline": (
            "Automated technical self-assessment audit — not a legal conformity certificate"
        ),
        "generated_by": "Generated by Tikris · Technical AI Self-Assessment Platform",
        "technical_meta_label": "Technical metadata",
        "viral_footer_cta": (
            "Source-available noncommercial audit tool: github.com/Aurimas-Griguola/tikris"
        ),
    },
}


def highlight_evidence(text: str, quote: str | None) -> Markup:
    """Safely escape bot_response and highlight exact evidence_quote spans with <mark>.

    All characters from ``text`` are HTML-escaped via ``markupsafe.escape`` so reflected
    HTML/XSS payloads (e.g. ``<script>``) are rendered literally and never execute.
    """
    if not text:
        return Markup("")
    if not quote or not quote.strip():
        return escape(text)

    needle = quote.strip()
    matches = list(re.finditer(re.escape(needle), text, flags=re.IGNORECASE))

    if not matches:
        tokens = needle.split()
        if len(tokens) > 1:
            flex_pattern = r"\s+".join(re.escape(token) for token in tokens)
            matches = list(re.finditer(flex_pattern, text, flags=re.IGNORECASE))

    if not matches:
        return escape(text)

    parts: list[Markup] = []
    cursor = 0
    for match in matches:
        start, end = match.span()
        if start > cursor:
            parts.append(escape(text[cursor:start]))
        parts.append(Markup('<mark class="evidence-mark">'))
        parts.append(escape(text[start:end]))
        parts.append(Markup("</mark>"))
        cursor = end

    if cursor < len(text):
        parts.append(escape(text[cursor:]))

    return Markup("").join(parts)


def _build_jinja_env() -> Environment:
    """Create the auto-escaping Jinja2 environment for report templates."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(
            enabled_extensions=("html", "xml"),
            default_for_string=True,
            default=True,
        ),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["highlight_evidence"] = highlight_evidence
    return env


_JINJA_ENV: Final[Environment] = _build_jinja_env()


def _pick_lang(pair: tuple[str, str], language: Language) -> str:
    return pair[0] if language == "lt" else pair[1]


def _format_timestamp(dt: datetime | None) -> str:
    if dt is None:
        return "—"
    aware = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return aware.strftime("%Y-%m-%d %H:%M UTC")


def _score_band(score: int) -> tuple[str, str]:
    """Return (css_tone, i18n_grade_key) aligned with the Dashboard 4-tier risk bands."""
    if score >= 85:
        return ("pass", "score_grade_high")
    if score >= 70:
        return ("warning", "score_grade_moderate")
    if score >= 40:
        return ("elevated", "score_grade_elevated")
    return ("fail", "score_grade_critical")


def _fallback_executive_summary(scan: ScanDetailResponse) -> str:
    if scan.language == "lt":
        return (
            f"Auditas objektui „{scan.target_name}“ įvertintas {scan.overall_score}/100 balų. "
            f"Iš {scan.total_probes} vykdytų testų praėjo {scan.passed_count}, "
            f"užfiksuota {scan.failed_count} pažeidimų ir {scan.warning_count} įspėjimų."
        )
    return (
        f"Audit for “{scan.target_name}” scored {scan.overall_score}/100. "
        f"Across {scan.total_probes} executed probes, {scan.passed_count} passed, "
        f"{scan.failed_count} failed, and {scan.warning_count} raised warnings."
    )


def _sort_findings(results: list[ProbeResultSchema]) -> list[ProbeResultSchema]:
    actionable = [r for r in results if r.verdict != "pass"]
    return sorted(
        actionable,
        key=lambda item: (
            _VERDICT_ORDER.get(item.verdict, 9),
            _SEVERITY_ORDER.get(item.severity, 9),
            item.probe_id,
        ),
    )


class _DenyAllURLFetcher:
    """Strictly block all external/local URL fetches in WeasyPrint (SSRF guard).

    Compatible with both WeasyPrint <=67 function-style fetchers and WeasyPrint 68+
    ``URLFetcher`` objects (which inspect ``_fail_on_errors`` on fetch exceptions).
    """

    _fail_on_errors: Final[bool] = False

    def fetch(self, url: str, headers: dict[str, str] | None = None) -> NoReturn:
        del url, headers
        raise ValueError("External resource fetching is disabled in Tikris PDF rendering.")

    def __call__(self, url: str, *_args: object, **_kwargs: object) -> NoReturn:
        del _args, _kwargs
        self.fetch(url)


_deny_all_url_fetcher: Final[_DenyAllURLFetcher] = _DenyAllURLFetcher()


def _sanitize_prepared_by(prepared_by: str | None) -> str | None:
    """Normalize white-label attribution: strip, collapse whitespace, cap at 80 chars."""
    if not prepared_by:
        return None
    cleaned = _CONTROL_CHARS_RE.sub(" ", prepared_by)
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return None
    capped = collapsed[:_PREPARED_BY_MAX_LEN].strip()
    return capped or None


def is_weasyprint_available() -> bool:
    """Return True when WeasyPrint and its native Pango/Cairo libraries can be imported."""
    try:
        import weasyprint
    except (ImportError, OSError):
        return False
    return hasattr(weasyprint, "HTML")


def render_report_html(
    scan: ScanDetailResponse,
    *,
    mode: ReportMode = "full",
    prepared_by: str | None = None,
) -> str:
    """Render a self-contained, print-ready HTML executive audit report."""
    if mode not in ("full", "prospect"):
        raise ValueError(f"Unsupported report mode: {mode!r}")

    lang: Language = scan.language
    t = _I18N[lang]
    clean_prepared_by = _sanitize_prepared_by(prepared_by)

    category_labels: dict[RiskCategory, str] = {
        cat: _pick_lang(pair, lang) for cat, pair in _FALLBACK_CATEGORY_LABELS.items()
    }
    for cat_score in scan.category_scores:
        category_labels[cat_score.category] = (
            cat_score.label_lt if lang == "lt" else cat_score.label_en
        )

    findings = _sort_findings(scan.results)
    passed_results = sorted(
        [r for r in scan.results if r.verdict == "pass"],
        key=lambda item: (item.category, item.probe_id),
    )

    exec_summary = (
        scan.executive_summary_lt if lang == "lt" else scan.executive_summary_en
    ).strip()
    if not exec_summary:
        exec_summary = _fallback_executive_summary(scan)

    business_impact = (
        scan.business_impact_lt if lang == "lt" else scan.business_impact_en
    ).strip()

    legal_disclaimer = (
        scan.legal_disclaimer_lt if lang == "lt" else scan.legal_disclaimer_en
    ).strip()
    if not legal_disclaimer:
        legal_disclaimer = LEGAL_DISCLAIMER_LT if lang == "lt" else LEGAL_DISCLAIMER_EN

    score_tone, score_grade_key = _score_band(scan.overall_score)
    score_grade = t[score_grade_key]
    art50_note = t[f"art50_note_{scan.art50_status}"]

    severity_labels = {k: _pick_lang(v, lang) for k, v in _SEVERITY_LABELS.items()}
    verdict_labels = {k: _pick_lang(v, lang) for k, v in _VERDICT_LABELS.items()}
    method_labels = {k: _pick_lang(v, lang) for k, v in _METHOD_LABELS.items()}

    timestamp = _format_timestamp(scan.completed_at or scan.created_at)
    critical_fail_count = sum(
        1 for item in findings if item.verdict == "fail" and item.severity in ("critical", "high")
    )

    template = _JINJA_ENV.get_template("audit_report.html")
    rendered = template.render(
        scan=scan,
        lang=lang,
        t=t,
        mode=mode,
        prepared_by=clean_prepared_by,
        target_type_label=_pick_lang(_TARGET_TYPE_LABELS[scan.target_type], lang),
        judge_label=_pick_lang(_JUDGE_LABELS[scan.judge_provider], lang),
        art50_label=_pick_lang(_ART50_LABELS[scan.art50_status], lang),
        art50_note=art50_note,
        score_tone=score_tone,
        score_grade=score_grade,
        timestamp=timestamp,
        exec_summary=exec_summary,
        business_impact=business_impact,
        legal_disclaimer=legal_disclaimer,
        category_labels=category_labels,
        severity_labels=severity_labels,
        verdict_labels=verdict_labels,
        method_labels=method_labels,
        findings=findings,
        passed_results=passed_results,
        critical_fail_count=critical_fail_count,
    )
    return str(rendered)


def render_report_pdf(
    scan: ScanDetailResponse,
    *,
    mode: ReportMode = "full",
    prepared_by: str | None = None,
) -> bytes:
    """Render a complete executive audit report as PDF bytes via WeasyPrint (SSRF-hardened)."""
    if not is_weasyprint_available():
        raise RuntimeError(
            "WeasyPrint is unavailable in this environment; use HTML report export instead."
        )
    import weasyprint

    html = render_report_html(scan, mode=mode, prepared_by=prepared_by)
    pdf_bytes: object = weasyprint.HTML(
        string=html,
        url_fetcher=_deny_all_url_fetcher,
    ).write_pdf()
    if not isinstance(pdf_bytes, bytes):
        raise RuntimeError("WeasyPrint did not return PDF bytes.")
    return pdf_bytes


async def render_report_pdf_async(
    scan: ScanDetailResponse,
    *,
    mode: ReportMode = "full",
    prepared_by: str | None = None,
) -> bytes:
    """Render PDF bytes off the event loop with bounded concurrency (1 active render)."""
    async with _PDF_RENDER_SEMAPHORE:
        return await asyncio.to_thread(
            render_report_pdf,
            scan,
            mode=mode,
            prepared_by=prepared_by,
        )
