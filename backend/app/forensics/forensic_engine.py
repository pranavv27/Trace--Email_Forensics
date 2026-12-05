"""Digital Forensics Investigation Engine."""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.models.email import Email
from app.models.forensics import AuditLog, EvidenceRecord, ForensicInvestigation, Notification
from app.models.user import User
from app.parsing.email_parser import ParsedEmail

FORENSIC_DISCLAIMER = (
    "DISCLAIMER: This automated investigation record is generated for cybersecurity triage and "
    "incident response. An application-generated report does NOT constitute legally admissible "
    "digital forensic evidence on its own without formal chain-of-custody procedures, verified "
    "acquisition logs, and certified forensic examiner attestation."
)


def _sha256_json(data: Any) -> str:
    canonical = json.dumps(data, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def create_forensic_investigation(
    db: Session,
    user: User,
    email_obj: Email,
    parsed: ParsedEmail,
) -> ForensicInvestigation:
    """Create a structured ForensicInvestigation with hashed EvidenceRecords and AuditLog."""
    now = datetime.now(timezone.utc)
    inv_uid = f"INV-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"

    header_analysis = {
        "from": parsed.sender,
        "sender_domain": parsed.sender_domain,
        "to": parsed.recipient,
        "reply_to": parsed.reply_to,
        "return_path": parsed.return_path,
        "message_id": parsed.message_id,
        "sent_at_utc": parsed.sent_at.isoformat() if parsed.sent_at else None,
        "spf": parsed.spf_result,
        "dkim": parsed.dkim_result,
        "dmarc": parsed.dmarc_result,
        "reply_to_mismatch": bool(
            parsed.reply_to
            and "@" in parsed.reply_to
            and parsed.sender_domain
            and parsed.reply_to.split("@", 1)[1].lower().strip(">") != parsed.sender_domain
        ),
        "mime_structure": parsed.mime_structure,
    }

    received_chain = [
        {
            "position": hop.position,
            "from_host": hop.from_host,
            "by_host": hop.by_host,
            "timestamp_utc": hop.timestamp_utc,
            "ips": hop.ips,
            "public_ips": hop.public_ips,
            "raw": hop.raw,
        }
        for hop in parsed.received_hops
    ]

    iocs = {
        "domains": sorted(
            list(
                {d for d in [parsed.sender_domain] if d}
                | {u.domain for u in email_obj.urls if u.domain}
            )
        ),
        "urls": parsed.urls,
        "public_ips": parsed.all_public_ips,
        "originating_ip_candidate": parsed.originating_ip,
        "attachment_sha256": [
            {"filename": a.filename, "sha256": a.sha256, "size_bytes": a.size_bytes}
            for a in parsed.attachments
        ],
    }

    evidence_items: List[Dict[str, Any]] = [
        {
            "record_type": "raw_email",
            "title": "Original RFC 5322 Email Source Integrity",
            "content": {
                "email_id": email_obj.id,
                "message_id": parsed.message_id,
                "raw_eml_sha256": parsed.raw_eml_sha256,
                "source": email_obj.source,
                "is_test_fixture": email_obj.is_test_fixture,
            },
        },
        {
            "record_type": "auth_result",
            "title": "Email Authentication & Header Alignment",
            "content": header_analysis,
        },
        {
            "record_type": "received_chain",
            "title": "SMTP Received Hop Timeline",
            "content": {"hops": received_chain},
        },
        {
            "record_type": "ioc_summary",
            "title": "Extracted Indicators of Compromise (IOCs)",
            "content": iocs,
        },
    ]

    for att in parsed.attachments:
        evidence_items.append(
            {
                "record_type": "attachment_hash",
                "title": f"Attachment Hash: {att.filename}",
                "content": {
                    "filename": att.filename,
                    "content_type": att.content_type,
                    "size_bytes": att.size_bytes,
                    "sha256": att.sha256,
                    "is_executable_or_macro": att.is_executable_or_macro,
                },
            }
        )

    bundle_hash = _sha256_json(evidence_items)
    summary = (
        f"Forensic investigation {inv_uid} for email '{parsed.subject}' from {parsed.sender}. "
        f"SPF={parsed.spf_result}, DKIM={parsed.dkim_result}, DMARC={parsed.dmarc_result}. "
        f"Extracted {len(parsed.urls)} URL(s), {len(parsed.all_public_ips)} public IP(s), "
        f"and {len(parsed.attachments)} attachment(s)."
    )

    inv = ForensicInvestigation(
        investigation_uid=inv_uid,
        email_id=email_obj.id,
        user_id=user.id,
        status="completed",
        summary=summary,
        iocs=iocs,
        header_analysis=header_analysis,
        received_chain=received_chain,
        evidence_bundle_sha256=bundle_hash,
        disclaimer=FORENSIC_DISCLAIMER,
    )
    db.add(inv)
    db.flush()

    for item in evidence_items:
        db.add(
            EvidenceRecord(
                investigation_id=inv.id,
                record_type=item["record_type"],
                title=item["title"],
                content=item["content"],
                sha256_hash=_sha256_json(item["content"]),
            )
        )

    db.add(
        AuditLog(
            user_id=user.id,
            action="forensic_investigation_created",
            resource_type="forensic_investigation",
            resource_id=inv_uid,
            details={"email_id": email_obj.id, "bundle_sha256": bundle_hash},
        )
    )
    db.add(
        Notification(
            user_id=user.id,
            severity="info",
            event_type="investigation_completed",
            title=f"Investigation {inv_uid} completed",
            message=summary,
            resource_id=inv_uid,
        )
    )
    db.flush()
    return inv
