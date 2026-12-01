"""Executive HTML and PDF audit report generation for Tikris."""

from app.reports.generator import (
    is_weasyprint_available,
    render_report_html,
    render_report_pdf,
    render_report_pdf_async,
)

__all__ = [
    "is_weasyprint_available",
    "render_report_html",
    "render_report_pdf",
    "render_report_pdf_async",
]
