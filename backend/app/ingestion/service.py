"""Email ingestion persistence service."""

from typing import Optional
from sqlalchemy.orm import Session

from app.models.email import Attachment, Email, EmailHeader
from app.models.user import User
from app.parsing.email_parser import ParsedEmail, parse_raw_email


def persist_parsed_email(
    db: Session,
    user: User,
    raw_bytes: bytes,
    source: str = "manual",
    account_id: Optional[int] = None,
    external_id: Optional[str] = None,
    is_test_fixture: bool = False,
) -> tuple[Email, ParsedEmail]:
    """Parse raw RFC 5322 email bytes and persist Email, headers, and attachments."""
    parsed = parse_raw_email(raw_bytes)

    # Deduplicate by external_id for synced accounts
    if external_id and account_id:
        existing = (
            db.query(Email)
            .filter(
                Email.user_id == user.id,
                Email.account_id == account_id,
                Email.external_id == external_id,
            )
            .first()
        )
        if existing:
            return existing, parsed

    email_obj = Email(
        user_id=user.id,
        account_id=account_id,
        external_id=external_id,
        message_id=parsed.message_id,
        source=source,
        is_test_fixture=is_test_fixture,
        sender=parsed.sender,
        sender_domain=parsed.sender_domain,
        recipient=parsed.recipient,
        reply_to=parsed.reply_to,
        return_path=parsed.return_path,
        subject=parsed.subject,
        body_text=parsed.body_text,
        body_html_sanitized=parsed.body_html_sanitized,
        snippet=parsed.snippet,
        spf_result=parsed.spf_result,
        dkim_result=parsed.dkim_result,
        dmarc_result=parsed.dmarc_result,
        originating_ip=parsed.originating_ip,
        sent_at=parsed.sent_at,
        raw_eml_sha256=parsed.raw_eml_sha256,
        raw_eml_content=parsed.raw_eml_content,
    )
    db.add(email_obj)
    db.flush()

    for idx, (h_name, h_val) in enumerate(parsed.headers):
        db.add(
            EmailHeader(
                email_id=email_obj.id,
                name=h_name[:255],
                value=h_val,
                position=idx,
            )
        )

    for att in parsed.attachments:
        db.add(
            Attachment(
                email_id=email_obj.id,
                filename=att.filename[:512],
                content_type=att.content_type[:255],
                size_bytes=att.size_bytes,
                sha256=att.sha256,
                is_executable_or_macro=att.is_executable_or_macro,
            )
        )

    db.flush()
    return email_obj, parsed
