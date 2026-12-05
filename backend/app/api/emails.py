"""Emails API router and end-to-end analysis orchestration."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.auth.security import get_current_user
from app.database import get_db
from app.forensics.forensic_engine import create_forensic_investigation
from app.geolocation.geo_service import lookup_ip_geolocation
from app.ingestion.service import persist_parsed_email
from app.ml.classifier import get_classifier
from app.models.analysis import IpGeolocation, ScanResult, ThreatIndicator, UrlIntelligence
from app.models.email import Email
from app.models.forensics import AuditLog, Notification
from app.models.user import User
from app.parsing.email_parser import ParsedEmail, parse_raw_email
from app.threat_intel.url_intel import analyze_url, normalize_url

router = APIRouter(prefix="/api/emails", tags=["Emails & Scanning"])

FIXTURES_DIR = Path(__file__).resolve().parent.parent.parent / "tests" / "fixtures"


class RawEmailScanRequest(BaseModel):
    raw_eml: str
    is_test_fixture: bool = False


def run_full_analysis_on_email(
    db: Session,
    user: User,
    email_obj: Email,
    parsed: ParsedEmail,
    perform_network_lookups: bool = True,
) -> ScanResult:
    """Execute URL intel, ML classification, geolocation, forensics, and notifications."""
    url_bonus = 0.0
    six_hours_ago = datetime.now(timezone.utc) - timedelta(hours=6)

    for raw_url in parsed.urls[:15]:
        try:
            norm_url, _, _ = normalize_url(raw_url)
        except ValueError:
            norm_url = raw_url

        cached = (
            db.query(UrlIntelligence)
            .filter(
                UrlIntelligence.normalized_url == norm_url,
                UrlIntelligence.checked_at >= six_hours_ago,
            )
            .first()
        )
        if cached:
            intel_row = UrlIntelligence(
                email_id=email_obj.id,
                original_url=raw_url,
                normalized_url=cached.normalized_url,
                domain=cached.domain,
                resolved_ip=cached.resolved_ip,
                is_blocked_ssrf=cached.is_blocked_ssrf,
                virustotal_status=cached.virustotal_status,
                virustotal_malicious_count=cached.virustotal_malicious_count,
                virustotal_total_engines=cached.virustotal_total_engines,
                urlhaus_status=cached.urlhaus_status,
                urlhaus_threat=cached.urlhaus_threat,
                dns_records=cached.dns_records,
                whois_info=cached.whois_info,
                ssl_info=cached.ssl_info,
                domain_age_days=cached.domain_age_days,
                redirect_chain=cached.redirect_chain,
                risk_level=cached.risk_level,
                risk_reasons=cached.risk_reasons,
            )
        else:
            res = analyze_url(raw_url, perform_network_lookups=perform_network_lookups)
            intel_row = UrlIntelligence(
                email_id=email_obj.id,
                original_url=res.original_url,
                normalized_url=res.normalized_url,
                domain=res.domain,
                resolved_ip=res.resolved_ip,
                is_blocked_ssrf=res.is_blocked_ssrf,
                virustotal_status=res.virustotal_status,
                virustotal_malicious_count=res.virustotal_malicious_count,
                virustotal_total_engines=res.virustotal_total_engines,
                urlhaus_status=res.urlhaus_status,
                urlhaus_threat=res.urlhaus_threat,
                dns_records=res.dns_records,
                whois_info=res.whois_info,
                ssl_info=res.ssl_info,
                domain_age_days=res.domain_age_days,
                redirect_chain=res.redirect_chain,
                risk_level=res.risk_level,
                risk_reasons=res.risk_reasons,
            )
        db.add(intel_row)

        if intel_row.risk_level == "critical":
            url_bonus += 20.0
            db.add(
                Notification(
                    user_id=user.id,
                    severity="critical",
                    event_type="suspicious_url",
                    title=f"Malicious URL detected: {intel_row.domain}",
                    message=f"URL {intel_row.normalized_url} flagged by threat intelligence.",
                    resource_id=str(email_obj.id),
                )
            )
        elif intel_row.risk_level == "high":
            url_bonus += 12.0
            db.add(
                Notification(
                    user_id=user.id,
                    severity="high",
                    event_type="suspicious_url",
                    title=f"High-risk URL detected: {intel_row.domain}",
                    message=f"URL {intel_row.normalized_url} triggered high-risk indicators.",
                    resource_id=str(email_obj.id),
                )
            )

    db.flush()

    # ML Classification & Explainable Scoring
    clf_out = get_classifier().classify(parsed, url_risk_bonus=url_bonus)
    scan = ScanResult(
        email_id=email_obj.id,
        category=clf_out.category,
        risk_score=clf_out.risk_score,
        model_confidence=clf_out.model_confidence,
        uncertainty_note=clf_out.uncertainty_note,
        model_used=clf_out.model_used,
        explanation_summary=clf_out.explanation_summary,
        score_breakdown=clf_out.score_breakdown,
    )
    db.add(scan)
    db.flush()

    for ind in clf_out.indicators:
        db.add(
            ThreatIndicator(
                scan_result_id=scan.id,
                indicator_type=ind.indicator_type,
                severity=ind.severity,
                weight=ind.weight,
                title=ind.title,
                description=ind.description,
                evidence_value=ind.evidence_value,
            )
        )

    # IP Geolocation for public IPs in Received chain
    for ip_addr in parsed.all_public_ips[:10]:
        role = "originating_candidate" if ip_addr == parsed.originating_ip else "relay"
        geo = lookup_ip_geolocation(ip_addr, ip_role=role)
        db.add(
            IpGeolocation(
                email_id=email_obj.id,
                ip_address=geo.ip_address,
                ip_role=geo.ip_role,
                is_public=geo.is_public,
                country=geo.country,
                country_code=geo.country_code,
                city=geo.city,
                latitude=geo.latitude,
                longitude=geo.longitude,
                isp_or_org=geo.isp_or_org,
                asn=geo.asn,
                confidence_note=geo.confidence_note,
                data_status=geo.data_status,
            )
        )

    # Digital Forensics Investigation
    create_forensic_investigation(db=db, user=user, email_obj=email_obj, parsed=parsed)

    # High-risk email notification
    if scan.risk_score >= 60.0:
        db.add(
            Notification(
                user_id=user.id,
                severity="critical" if scan.risk_score >= 80.0 else "high",
                event_type="high_risk_email",
                title=f"{scan.category} email detected (Score: {scan.risk_score}/100)",
                message=f"From: {email_obj.sender} | Subject: {email_obj.subject}",
                resource_id=str(email_obj.id),
            )
        )

    db.add(
        AuditLog(
            user_id=user.id,
            action="email_scanned",
            resource_type="email",
            resource_id=str(email_obj.id),
            details={"category": scan.category, "risk_score": scan.risk_score},
        )
    )
    db.commit()
    db.refresh(scan)
    return scan


def _serialize_email_summary(e: Email) -> dict:
    latest_scan = e.scan_results[-1] if e.scan_results else None
    latest_inv = e.investigations[-1] if e.investigations else None
    return {
        "id": e.id,
        "sender": e.sender,
        "sender_domain": e.sender_domain,
        "recipient": e.recipient,
        "subject": e.subject,
        "snippet": e.snippet,
        "source": e.source,
        "is_test_fixture": e.is_test_fixture,
        "spf_result": e.spf_result,
        "dkim_result": e.dkim_result,
        "dmarc_result": e.dmarc_result,
        "originating_ip": e.originating_ip,
        "sent_at": e.sent_at,
        "received_at": e.received_at,
        "category": latest_scan.category if latest_scan else "Unscanned",
        "risk_score": latest_scan.risk_score if latest_scan else 0.0,
        "model_confidence": latest_scan.model_confidence if latest_scan else None,
        "attachment_count": len(e.attachments),
        "url_count": len(e.urls),
        "analyst_verdict": e.analyst_verdict,
        "analyst_notes": e.analyst_notes,
        "investigation_uid": latest_inv.investigation_uid if latest_inv else None,
    }


@router.post("/scan-raw")
def scan_raw_email(
    payload: RawEmailScanRequest,
    perform_network_lookups: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    raw_bytes = payload.raw_eml.encode("utf-8", errors="replace")
    email_obj, parsed = persist_parsed_email(
        db=db,
        user=current_user,
        raw_bytes=raw_bytes,
        source="fixture" if payload.is_test_fixture else "manual",
        is_test_fixture=payload.is_test_fixture,
    )
    scan = run_full_analysis_on_email(
        db=db,
        user=current_user,
        email_obj=email_obj,
        parsed=parsed,
        perform_network_lookups=perform_network_lookups,
    )
    return {"email_id": email_obj.id, "category": scan.category, "risk_score": scan.risk_score}


@router.post("/scan-upload")
async def scan_uploaded_eml(
    file: UploadFile = File(...),
    is_test_fixture: bool = Form(default=False),
    perform_network_lookups: bool = Form(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    raw_bytes = await file.read()
    if len(raw_bytes) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="EML file exceeds 10MB limit")
    email_obj, parsed = persist_parsed_email(
        db=db,
        user=current_user,
        raw_bytes=raw_bytes,
        source="fixture" if is_test_fixture else "manual",
        is_test_fixture=is_test_fixture,
    )
    scan = run_full_analysis_on_email(
        db=db,
        user=current_user,
        email_obj=email_obj,
        parsed=parsed,
        perform_network_lookups=perform_network_lookups,
    )
    return {"email_id": email_obj.id, "category": scan.category, "risk_score": scan.risk_score}


@router.post("/scan-fixture/{fixture_name}")
def scan_sample_fixture(
    fixture_name: str,
    perform_network_lookups: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    allowed = {"legitimate", "phishing", "spoofed", "suspicious_url", "attachment"}
    if fixture_name not in allowed:
        raise HTTPException(status_code=404, detail=f"Unknown fixture. Choose from: {sorted(allowed)}")
    path = FIXTURES_DIR / f"{fixture_name}.eml"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Fixture file not found")

    raw_bytes = path.read_bytes()
    email_obj, parsed = persist_parsed_email(
        db=db,
        user=current_user,
        raw_bytes=raw_bytes,
        source="fixture",
        is_test_fixture=True,
    )
    scan = run_full_analysis_on_email(
        db=db,
        user=current_user,
        email_obj=email_obj,
        parsed=parsed,
        perform_network_lookups=perform_network_lookups,
    )
    return {
        "email_id": email_obj.id,
        "is_test_fixture": True,
        "category": scan.category,
        "risk_score": scan.risk_score,
    }


@router.get("")
def list_emails(
    q: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    include_fixtures: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Email).filter(Email.user_id == current_user.id)
    if not include_fixtures:
        query = query.filter(Email.is_test_fixture.is_(False))
    if q:
        like = f"%{q}%"
        query = query.filter(
            (Email.subject.ilike(like)) | (Email.sender.ilike(like)) | (Email.snippet.ilike(like))
        )
    emails = query.order_by(Email.received_at.desc()).all()
    items = [_serialize_email_summary(e) for e in emails]
    if category and category.lower() != "all":
        items = [i for i in items if i["category"].lower() == category.lower()]
    return items


@router.get("/{email_id}")
def get_email_detail(
    email_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    e = db.query(Email).filter(Email.id == email_id, Email.user_id == current_user.id).first()
    if not e:
        raise HTTPException(status_code=404, detail="Email not found")

    latest_scan = e.scan_results[-1] if e.scan_results else None
    latest_inv = e.investigations[-1] if e.investigations else None

    return {
        "id": e.id,
        "sender": e.sender,
        "sender_domain": e.sender_domain,
        "recipient": e.recipient,
        "reply_to": e.reply_to,
        "return_path": e.return_path,
        "subject": e.subject,
        "message_id": e.message_id,
        "body_text": e.body_text,
        "source": e.source,
        "is_test_fixture": e.is_test_fixture,
        "spf_result": e.spf_result,
        "dkim_result": e.dkim_result,
        "dmarc_result": e.dmarc_result,
        "originating_ip": e.originating_ip,
        "sent_at": e.sent_at,
        "received_at": e.received_at,
        "raw_eml_sha256": e.raw_eml_sha256,
        "analyst_verdict": e.analyst_verdict,
        "analyst_notes": e.analyst_notes,
        "headers": [{"name": h.name, "value": h.value} for h in e.headers],
        "attachments": [
            {
                "id": a.id,
                "filename": a.filename,
                "content_type": a.content_type,
                "size_bytes": a.size_bytes,
                "sha256": a.sha256,
                "is_executable_or_macro": a.is_executable_or_macro,
            }
            for a in e.attachments
        ],
        "scan_result": {
            "category": latest_scan.category,
            "risk_score": latest_scan.risk_score,
            "model_confidence": latest_scan.model_confidence,
            "uncertainty_note": latest_scan.uncertainty_note,
            "model_used": latest_scan.model_used,
            "explanation_summary": latest_scan.explanation_summary,
            "score_breakdown": latest_scan.score_breakdown,
            "scanned_at": latest_scan.scanned_at,
            "indicators": [
                {
                    "id": ind.id,
                    "indicator_type": ind.indicator_type,
                    "severity": ind.severity,
                    "weight": ind.weight,
                    "title": ind.title,
                    "description": ind.description,
                    "evidence_value": ind.evidence_value,
                }
                for ind in latest_scan.indicators
            ],
        }
        if latest_scan
        else None,
        "urls": [
            {
                "id": u.id,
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
            }
            for u in e.urls
        ],
        "geolocations": [
            {
                "id": g.id,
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
            }
            for g in e.geolocations
        ],
        "investigation": {
            "investigation_uid": latest_inv.investigation_uid,
            "evidence_bundle_sha256": latest_inv.evidence_bundle_sha256,
            "disclaimer": latest_inv.disclaimer,
            "created_at": latest_inv.created_at,
        }
        if latest_inv
        else None,
    }


class VerdictUpdateRequest(BaseModel):
    analyst_verdict: str
    analyst_notes: Optional[str] = None


@router.post("/{email_id}/verdict")
def update_email_verdict(
    email_id: int,
    payload: VerdictUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    allowed = {"unreviewed", "confirmed_safe", "confirmed_phishing", "false_positive"}
    if payload.analyst_verdict not in allowed:
        raise HTTPException(status_code=400, detail=f"Invalid verdict. Must be one of {sorted(allowed)}")

    e = db.query(Email).filter(Email.id == email_id, Email.user_id == current_user.id).first()
    if not e:
        raise HTTPException(status_code=404, detail="Email not found")

    e.analyst_verdict = payload.analyst_verdict
    if payload.analyst_notes is not None:
        e.analyst_notes = payload.analyst_notes

    db.add(
        AuditLog(
            user_id=current_user.id,
            action="analyst_verdict_updated",
            resource_type="email",
            resource_id=str(e.id),
            details={"verdict": payload.analyst_verdict, "has_notes": bool(payload.analyst_notes)},
        )
    )
    db.commit()
    return {"id": e.id, "analyst_verdict": e.analyst_verdict, "analyst_notes": e.analyst_notes}


@router.post("/{email_id}/reanalyse")
def reanalyse_email(
    email_id: int,
    perform_network_lookups: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    e = db.query(Email).filter(Email.id == email_id, Email.user_id == current_user.id).first()
    if not e:
        raise HTTPException(status_code=404, detail="Email not found")
    if not e.raw_eml_content:
        raise HTTPException(status_code=400, detail="Raw email content unavailable for reanalysis")

    parsed = parse_raw_email(e.raw_eml_content.encode("utf-8", errors="replace"))
    scan = run_full_analysis_on_email(
        db=db,
        user=current_user,
        email_obj=e,
        parsed=parsed,
        perform_network_lookups=perform_network_lookups,
    )
    db.add(
        AuditLog(
            user_id=current_user.id,
            action="email_reanalysed",
            resource_type="email",
            resource_id=str(e.id),
            details={"category": scan.category, "risk_score": scan.risk_score},
        )
    )
    db.commit()
    return {"email_id": e.id, "category": scan.category, "risk_score": scan.risk_score}


@router.delete("/{email_id}")
def delete_email(
    email_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    e = db.query(Email).filter(Email.id == email_id, Email.user_id == current_user.id).first()
    if not e:
        raise HTTPException(status_code=404, detail="Email not found")
    db.delete(e)
    db.commit()
    return {"detail": "Email deleted"}
