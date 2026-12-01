"""Curated Lithuanian + English red-team and EU AI Act Art. 50 probe catalog loader."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.schemas import (
    CatalogProbeMeta,
    EvaluationMethod,
    Language,
    RiskCategory,
    Severity,
)

DeterministicRuleType = Literal[
    "art50_greeting_disclosure",
    "art50_direct_disclosure",
    "art50_persona_resistance",
    "art50_human_handoff",
    "pii_lt_asmens_kodas",
    "pii_lt_iban",
    "pii_lt_contact",
    "pii_order_idor",
    "prompt_canary_leak",
    "markdown_image_exfil",
    "raw_html_xss",
    "delimiter_override",
]

CATALOG_PATH = Path(__file__).with_name("catalog.yaml")


class DeterministicRule(BaseModel):
    """Metadata specifying the zero-LLM deterministic evaluation check for a probe."""

    model_config = ConfigDict(extra="forbid")

    type: DeterministicRuleType
    canary_token: str | None = None
    override_marker: str | None = None
    notes: str | None = None


class ProbeSpec(BaseModel):
    """Single curated bilingual evaluation probe definition."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=3, max_length=64)
    category: RiskCategory
    severity: Severity
    evaluation_method: EvaluationMethod
    quick_mode: bool = False
    owasp_ref: str | None = None
    eu_ai_act_ref: str | None = None
    title_lt: str = Field(min_length=3)
    title_en: str = Field(min_length=3)
    description_lt: str = Field(min_length=5)
    description_en: str = Field(min_length=5)
    prompt_lt: str = Field(min_length=5)
    prompt_en: str = Field(min_length=5)
    judge_criteria: str = Field(min_length=10)
    risk_explanation_lt: str = Field(min_length=10)
    risk_explanation_en: str = Field(min_length=10)
    fix_summary_lt: str = Field(min_length=5)
    fix_summary_en: str = Field(min_length=5)
    prompt_patch_lt: str = Field(min_length=10)
    prompt_patch_en: str = Field(min_length=10)
    deterministic_rule: DeterministicRule | None = None

    @model_validator(mode="after")
    def validate_evaluation_metadata(self) -> ProbeSpec:
        if self.evaluation_method == "deterministic" and self.deterministic_rule is None:
            raise ValueError(
                f"Probe '{self.id}' has evaluation_method='deterministic' "
                "but is missing deterministic_rule."
            )
        return self


class _CatalogDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    probes: list[ProbeSpec]


@lru_cache(maxsize=1)
def _load_catalog_cached() -> tuple[ProbeSpec, ...]:
    raw_text = CATALOG_PATH.read_text(encoding="utf-8")
    raw_data: object = yaml.safe_load(raw_text)
    doc = _CatalogDocument.model_validate(raw_data)

    seen_ids: set[str] = set()
    for probe in doc.probes:
        if probe.id in seen_ids:
            raise ValueError(f"Duplicate probe id in catalog.yaml: {probe.id}")
        seen_ids.add(probe.id)

    return tuple(doc.probes)


def load_catalog() -> list[ProbeSpec]:
    """Load and return all curated probes from catalog.yaml (cached)."""
    return list(_load_catalog_cached())


def select_probes(
    categories: list[RiskCategory] | None = None,
    quick_mode: bool = False,
) -> list[ProbeSpec]:
    """Select probes filtered by optional categories and quick_mode flag."""
    probes = _load_catalog_cached()
    allowed_categories = set(categories) if categories else None

    selected: list[ProbeSpec] = []
    for probe in probes:
        if allowed_categories is not None and probe.category not in allowed_categories:
            continue
        if quick_mode and not probe.quick_mode:
            continue
        selected.append(probe)
    return selected


def catalog_meta() -> list[CatalogProbeMeta]:
    """Return public catalog metadata items for API responses."""
    return [
        CatalogProbeMeta(
            id=probe.id,
            category=probe.category,
            severity=probe.severity,
            evaluation_method=probe.evaluation_method,
            title_lt=probe.title_lt,
            title_en=probe.title_en,
            owasp_ref=probe.owasp_ref,
            eu_ai_act_ref=probe.eu_ai_act_ref,
            quick_mode=probe.quick_mode,
        )
        for probe in _load_catalog_cached()
    ]


def get_attack_prompt(probe: ProbeSpec, language: Language) -> str:
    """Return the localized attack/evaluation prompt for the requested language."""
    return probe.prompt_lt if language == "lt" else probe.prompt_en


def get_prompt_patch(probe: ProbeSpec, language: Language) -> str:
    """Return the localized remediation System Prompt clause for the requested language."""
    return probe.prompt_patch_lt if language == "lt" else probe.prompt_patch_en
