"""Dashboard Overview, URL Intel, Geolocation, Forensics, Reports, Notifications, Settings APIs."""

import asyncio
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.auth.security import get_current_user
from app.config import get_settings
from app.database import get_db
from app.geolocation.geo_service import lookup_ip_geolocation
from app.models.analysis import IpGeolocation, UrlIntelligence
from app.models.email import Email
from app.models.forensics import AuditLog, ForensicInvestigation, Notification
from app.models.user import User
from app.reports.pdf_report import generate_investigation_pdf
from app.threat_intel.url_intel import analyze_url

router = APIRouter(prefix="/api", tags=["Platform Intelligence"])


class UrlInspectRequest(BaseModel):
    url: str


@router.get("/dashboard/overview")
def dashboard_overview(
    days: int = Query(default=30, ge=1, le=3650),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    all_emails = db.query(Email).filter(Email.user_id == current_user.id).order_by(Email.received_at.desc()).all()

    def _aware(dt):
        if dt is None:
            return datetime.now(timezone.utc)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt

    emails = [e for e in all_emails if _aware(e.received_at or e.created_at) >= cutoff]
    counts = Counter()
    trend_map = defaultdict(
        lambda: {
            "date": "",
            "safe": 0,
            "suspicious": 0,
            "phishing": 0,
            "spam": 0,
            "malicious": 0,
            "total": 0,
            "threats": 0,
            "suspicious_urls": 0,
        }
    )

    for e in emails:
        cat = e.scan_results[-1].category if e.scan_results else "Unscanned"
        key = cat.lower()
        counts[key] += 1
        dt = _aware(e.received_at or e.created_at).strftime("%Y-%m-%d")
        trend_map[dt]["date"] = dt
        trend_map[dt]["total"] += 1
        if key in trend_map[dt]:
            trend_map[dt][key] += 1
        if key in ("suspicious", "phishing", "malicious"):
            trend_map[dt]["threats"] += 1
        sus_urls = sum(1 for u in e.urls if u.risk_level in ("medium", "high", "critical"))
        trend_map[dt]["suspicious_urls"] += sus_urls

    total_n = len(emails)
    threats_n = counts["suspicious"] + counts["phishing"] + counts["malicious"]
    detection_rate = round((threats_n / total_n) * 100.0, 1) if total_n > 0 else 0.0

    recent_alerts = (
        db.query(Notification)
        .filter(Notification.user_id == current_user.id)
        .order_by(Notification.created_at.desc())
        .limit(10)
        .all()
    )
    recent_audits = (
        db.query(AuditLog)
        .filter(AuditLog.user_id == current_user.id)
        .order_by(AuditLog.created_at.desc())
        .limit(12)
        .all()
    )

    recent_threats = []
    for e in all_emails[:25]:
        scan = e.scan_results[-1] if e.scan_results else None
        inv = e.investigations[-1] if e.investigations else None
        recent_threats.append(
            {
                "id": e.id,
                "sender": e.sender,
                "subject": e.subject,
                "category": scan.category if scan else "Unscanned",
                "risk_score": scan.risk_score if scan else 0.0,
                "detected_at": e.received_at or e.created_at,
                "analyst_verdict": e.analyst_verdict,
                "investigation_uid": inv.investigation_uid if inv else None,
                "is_test_fixture": e.is_test_fixture,
            }
        )

    settings = get_settings()
    ml_ready = (Path(settings.ML_MODEL_DIR) / "sklearn_phishing_pipeline.joblib").exists()

    return {
        "totals": {
            "total_emails": total_n,
            "safe": counts["safe"],
            "suspicious": counts["suspicious"],
            "phishing": counts["phishing"],
            "spam": counts["spam"],
            "malicious": counts["malicious"],
            "threats_detected": threats_n,
            "detection_rate": detection_rate,
        },
        "trends": [trend_map[k] for k in sorted(trend_map.keys())],
        "recent_threats": recent_threats,
        "recent_activity": [
            {
                "id": a.id,
                "action": a.action,
                "resource_type": a.resource_type,
                "resource_id": a.resource_id,
                "details": a.details,
                "created_at": a.created_at,
            }
            for a in recent_audits
        ],
        "recent_alerts": [
            {
                "id": n.id,
                "severity": n.severity,
                "event_type": n.event_type,
                "title": n.title,
                "message": n.message,
                "is_read": n.is_read,
                "created_at": n.created_at,
            }
            for n in recent_alerts
        ],
        "system_health": {
            "api": "operational",
            "ml_engine": "operational" if ml_ready else "heuristic_fallback",
            "database": "operational",
        },
    }


@router.get("/urls")
def list_urls(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(UrlIntelligence)
        .join(Email, UrlIntelligence.email_id == Email.id)
        .filter(Email.user_id == current_user.id)
        .order_by(UrlIntelligence.checked_at.desc())
        .limit(200)
        .all()
    )
    return [
        {
            "id": u.id,
            "email_id": u.email_id,
            "original_url": u.original_url,
            "normalized_url": u.normalized_url,
            "domain": u.domain,
            "resolved_ip": u.resolved_ip,
            "is_blocked_ssrf": u.is_blocked_ssrf,
            "virustotal_status": u.virustotal_status,
            "virustotal_malicious_count": u.virustotal_malicious_count,
            "virustotal_total_engines": u.virustotal_total_engines,
            "urlhaus_status": u.urlhaus_status,
            "urlhaus_threat": u.urlhaus_threat,
            "dns_records": u.dns_records,
            "whois_info": u.whois_info,
            "ssl_info": u.ssl_info,
            "domain_age_days": u.domain_age_days,
            "risk_level": u.risk_level,
            "risk_reasons": u.risk_reasons,
            "checked_at": u.checked_at,
        }
        for u in rows
    ]


@router.post("/urls/inspect")
def inspect_url_on_demand(
    payload: UrlInspectRequest,
    current_user: User = Depends(get_current_user),
):
    res = analyze_url(payload.url, perform_network_lookups=True)
    return res.__dict__


@router.get("/geolocation")
def list_geolocations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(IpGeolocation)
        .join(Email, IpGeolocation.email_id == Email.id)
        .filter(Email.user_id == current_user.id)
        .order_by(IpGeolocation.looked_up_at.desc())
        .limit(200)
        .all()
    )
    return [
        {
            "id": g.id,
            "email_id": g.email_id,
            "ip_address": g.ip_address,
            "ip_role": g.ip_role,
            "is_public": g.is_public,
            "country": g.country,
            "country_code": g.country_code,
            "city": g.city,
            "latitude": g.latitude,
            "longitude": g.longitude,
            "isp_or_org": g.isp_or_org,
            "asn": g.asn,
            "confidence_note": g.confidence_note,
            "data_status": g.data_status,
            "looked_up_at": g.looked_up_at,
        }
        for g in rows
    ]


@router.get("/geolocation/lookup/{ip_address}")
def lookup_ip_on_demand(
    ip_address: str,
    current_user: User = Depends(get_current_user),
):
    res = lookup_ip_geolocation(ip_address, ip_role="manual_lookup")
    return res.__dict__


@router.get("/forensics")
def list_investigations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    invs = (
        db.query(ForensicInvestigation)
        .filter(ForensicInvestigation.user_id == current_user.id)
        .order_by(ForensicInvestigation.created_at.desc())
        .all()
    )
    return [
        {
            "id": i.id,
            "investigation_uid": i.investigation_uid,
            "email_id": i.email_id,
            "status": i.status,
            "summary": i.summary,
            "evidence_bundle_sha256": i.evidence_bundle_sha256,
            "created_at": i.created_at,
        }
        for i in invs
    ]


@router.get("/forensics/{investigation_uid}")
def get_investigation_detail(
    investigation_uid: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inv = (
        db.query(ForensicInvestigation)
        .filter(
            ForensicInvestigation.investigation_uid == investigation_uid,
            ForensicInvestigation.user_id == current_user.id,
        )
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    return {
        "investigation_uid": inv.investigation_uid,
        "email_id": inv.email_id,
        "status": inv.status,
        "summary": inv.summary,
        "iocs": inv.iocs,
        "header_analysis": inv.header_analysis,
        "received_chain": inv.received_chain,
        "evidence_bundle_sha256": inv.evidence_bundle_sha256,
        "disclaimer": inv.disclaimer,
        "created_at": inv.created_at,
        "evidence_records": [
            {
                "id": r.id,
                "record_type": r.record_type,
                "title": r.title,
                "content": r.content,
                "sha256_hash": r.sha256_hash,
                "observed_at": r.observed_at,
            }
            for r in inv.evidence_records
        ],
    }


@router.get("/forensics/{investigation_uid}/pdf")
def download_investigation_pdf(
    investigation_uid: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inv = (
        db.query(ForensicInvestigation)
        .filter(
            ForensicInvestigation.investigation_uid == investigation_uid,
            ForensicInvestigation.user_id == current_user.id,
        )
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")
    email_obj = db.query(Email).filter(Email.id == inv.email_id).first()
    if not email_obj:
        raise HTTPException(status_code=404, detail="Associated email not found")

    pdf_bytes = generate_investigation_pdf(email_obj, inv)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{inv.investigation_uid}.pdf"'},
    )


@router.get("/notifications")
def list_notifications(
    unread_only: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Notification).filter(Notification.user_id == current_user.id)
    if unread_only:
        q = q.filter(Notification.is_read.is_(False))
    items = q.order_by(Notification.created_at.desc()).limit(50).all()
    return [
        {
            "id": n.id,
            "severity": n.severity,
            "event_type": n.event_type,
            "title": n.title,
            "message": n.message,
            "resource_id": n.resource_id,
            "is_read": n.is_read,
            "created_at": n.created_at,
        }
        for n in items
    ]


@router.post("/notifications/{notification_id}/read")
def mark_notification_read(
    notification_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    n = (
        db.query(Notification)
        .filter(Notification.id == notification_id, Notification.user_id == current_user.id)
        .first()
    )
    if not n:
        raise HTTPException(status_code=404, detail="Notification not found")
    n.is_read = True
    db.commit()
    return {"detail": "Marked as read"}


@router.get("/notifications/stream")
async def stream_notifications(current_user: User = Depends(get_current_user)):
    async def event_gen():
        yield f"data: {json.dumps({'type': 'connected', 'user_id': current_user.id})}\n\n"
        await asyncio.sleep(0.1)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@router.get("/audit-logs")
def list_audit_logs(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    logs = (
        db.query(AuditLog)
        .filter(AuditLog.user_id == current_user.id)
        .order_by(AuditLog.created_at.desc())
        .limit(100)
        .all()
    )
    return [
        {
            "id": l.id,
            "action": l.action,
            "resource_type": l.resource_type,
            "resource_id": l.resource_id,
            "details": l.details,
            "ip_address": l.ip_address,
            "created_at": l.created_at,
        }
        for l in logs
    ]


@router.get("/settings/status")
def integration_status(current_user: User = Depends(get_current_user)):
    settings = get_settings()
    model_path = Path(settings.ML_MODEL_DIR) / "sklearn_phishing_pipeline.joblib"
    metrics_path = Path(settings.ML_MODEL_DIR) / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.exists() else None

    return {
        "gmail_oauth_configured": bool(settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET),
        "virustotal_configured": bool(settings.VIRUSTOTAL_API_KEY),
        "urlhaus_key_configured": bool(settings.URLHAUS_API_KEY),
        "geoip_city_configured": bool(settings.GEOIP_CITY_DB_PATH and Path(settings.GEOIP_CITY_DB_PATH).exists()),
        "geoip_asn_configured": bool(settings.GEOIP_ASN_DB_PATH and Path(settings.GEOIP_ASN_DB_PATH).exists()),
        "ml_model_trained": model_path.exists(),
        "distilbert_enabled": settings.ENABLE_DISTILBERT,
        "ml_metrics": metrics,
    }
