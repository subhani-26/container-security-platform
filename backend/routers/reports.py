"""
Reports router - GET /reports, GET /reports/{scan_id}, GET /reports/{scan_id}/download
Generates and exports comprehensive JSON and HTML security reports.
"""
from __future__ import annotations

import logging
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from backend.services.report_service import (
    build_report_data,
    list_saved_reports,
    save_html_report,
    save_json_report,
)
from database.connection import get_db

logger = logging.getLogger(__name__)
router = APIRouter()


@router.get("/reports")
def list_reports():
    """List previously exported JSON and HTML report files in ``reports/``."""
    return {"reports": list_saved_reports()}


@router.get("/reports/{scan_id}")
def generate_report(
    scan_id: str,
    save: bool = Query(
        default=False,
        description="When true, persist JSON and HTML report files to reports/",
    ),
    db: Session = Depends(get_db),
):
    """Generate a comprehensive security report for a scan."""
    report = build_report_data(db, scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    if save:
        json_path = save_json_report(report, scan_id)
        html_path = save_html_report(report, scan_id)
        report["saved_files"] = {
            "json": json_path.name,
            "html": html_path.name,
        }

    return report


@router.get("/reports/{scan_id}/download")
def download_report(
    scan_id: str,
    format: Literal["json", "html"] = Query(
        default="html",
        description="Export format: html or json",
    ),
    db: Session = Depends(get_db),
):
    """Generate, save to ``reports/``, and download a JSON or HTML report."""
    report = build_report_data(db, scan_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    if format == "html":
        file_path = save_html_report(report, scan_id)
        media_type = "text/html; charset=utf-8"
    else:
        file_path = save_json_report(report, scan_id)
        media_type = "application/json"

    return FileResponse(
        path=str(file_path),
        media_type=media_type,
        filename=file_path.name,
    )
