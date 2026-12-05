"""Email, EmailHeader, and Attachment models."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Email(Base):
    __tablename__ = "emails"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    account_id = Column(Integer, ForeignKey("connected_accounts.id", ondelete="SET NULL"), nullable=True, index=True)

    external_id = Column(String(255), nullable=True, index=True)  # Gmail message ID or IMAP UID
    message_id = Column(String(512), nullable=True, index=True)
    source = Column(String(50), default="manual", nullable=False)  # gmail, imap, manual, fixture
    is_test_fixture = Column(Boolean, default=False, nullable=False)

    sender = Column(String(512), nullable=False, index=True)
    sender_domain = Column(String(255), nullable=True, index=True)
    recipient = Column(String(512), nullable=True)
    reply_to = Column(String(512), nullable=True)
    return_path = Column(String(512), nullable=True)
    subject = Column(String(1000), nullable=True)
    body_text = Column(Text, nullable=True)
    body_html_sanitized = Column(Text, nullable=True)
    snippet = Column(String(500), nullable=True)

    # Authentication results parsed from headers
    spf_result = Column(String(50), default="unknown", nullable=False)
    dkim_result = Column(String(50), default="unknown", nullable=False)
    dmarc_result = Column(String(50), default="unknown", nullable=False)

    originating_ip = Column(String(64), nullable=True, index=True)
    sent_at = Column(DateTime(timezone=True), nullable=True, index=True)
    received_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    # Forensic preservation
    raw_eml_sha256 = Column(String(64), nullable=False, index=True)
    raw_eml_content = Column(Text, nullable=True)  # Preserved RFC 5322 raw source for forensic inspection

    # Analyst triage & notes
    analyst_verdict = Column(String(50), default="unreviewed", nullable=False)  # unreviewed, confirmed_safe, confirmed_phishing, false_positive
    analyst_notes = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="emails")
    account = relationship("ConnectedAccount", back_populates="emails")
    headers = relationship("EmailHeader", back_populates="email", cascade="all, delete-orphan")
    attachments = relationship("Attachment", back_populates="email", cascade="all, delete-orphan")
    scan_results = relationship("ScanResult", back_populates="email", cascade="all, delete-orphan")
    urls = relationship("UrlIntelligence", back_populates="email", cascade="all, delete-orphan")
    geolocations = relationship("IpGeolocation", back_populates="email", cascade="all, delete-orphan")
    investigations = relationship("ForensicInvestigation", back_populates="email", cascade="all, delete-orphan")


class EmailHeader(Base):
    __tablename__ = "email_headers"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(255), nullable=False, index=True)
    value = Column(Text, nullable=False)
    position = Column(Integer, default=0, nullable=False)

    email = relationship("Email", back_populates="headers")


class Attachment(Base):
    __tablename__ = "attachments"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(512), nullable=False)
    content_type = Column(String(255), nullable=False)
    size_bytes = Column(Integer, default=0, nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    is_executable_or_macro = Column(Boolean, default=False, nullable=False)

    email = relationship("Email", back_populates="attachments")
