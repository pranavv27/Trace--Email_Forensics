"""ForensicInvestigation, EvidenceRecord, AuditLog, and Notification models."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class ForensicInvestigation(Base):
    __tablename__ = "forensic_investigations"

    id = Column(Integer, primary_key=True, index=True)
    investigation_uid = Column(String(64), unique=True, index=True, nullable=False)
    email_id = Column(Integer, ForeignKey("emails.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)

    status = Column(String(50), default="completed", nullable=False)
    summary = Column(Text, nullable=False)
    iocs = Column(JSON, nullable=True)
    header_analysis = Column(JSON, nullable=True)
    received_chain = Column(JSON, nullable=True)
    evidence_bundle_sha256 = Column(String(64), nullable=False)
    disclaimer = Column(Text, nullable=False)

    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    email = relationship("Email", back_populates="investigations")
    user = relationship("User", back_populates="investigations")
    evidence_records = relationship("EvidenceRecord", back_populates="investigation", cascade="all, delete-orphan")


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id = Column(Integer, primary_key=True, index=True)
    investigation_id = Column(Integer, ForeignKey("forensic_investigations.id", ondelete="CASCADE"), nullable=False, index=True)

    record_type = Column(String(80), nullable=False, index=True)  # raw_email, header, attachment_hash, url_ioc, ip_hop, auth_result
    title = Column(String(255), nullable=False)
    content = Column(JSON, nullable=False)
    sha256_hash = Column(String(64), nullable=False)
    observed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    investigation = relationship("ForensicInvestigation", back_populates="evidence_records")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(100), nullable=True)
    resource_id = Column(String(100), nullable=True)
    details = Column(JSON, nullable=True)
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="audit_logs")


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    severity = Column(String(30), default="info", nullable=False)  # info, warning, high, critical
    event_type = Column(String(80), nullable=False, index=True)  # high_risk_email, suspicious_url, scan_failed, investigation_completed
    title = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    resource_id = Column(String(100), nullable=True)
    is_read = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="notifications")
