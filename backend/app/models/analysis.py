"""ScanResult, ThreatIndicator, UrlIntelligence, and IpGeolocation models."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id", ondelete="CASCADE"), nullable=False, index=True)

    category = Column(String(50), nullable=False, index=True)  # Safe, Suspicious, Phishing, Spam, Malicious
    risk_score = Column(Float, nullable=False, index=True)  # 0.0 - 100.0
    model_confidence = Column(Float, nullable=True)  # 0.0 - 1.0 (separated from overall threat risk)
    uncertainty_note = Column(String(512), nullable=True)
    model_used = Column(String(128), nullable=False)
    explanation_summary = Column(Text, nullable=False)
    score_breakdown = Column(JSON, nullable=True)

    scanned_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    email = relationship("Email", back_populates="scan_results")
    indicators = relationship("ThreatIndicator", back_populates="scan_result", cascade="all, delete-orphan")


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    scan_result_id = Column(Integer, ForeignKey("scan_results.id", ondelete="CASCADE"), nullable=False, index=True)

    indicator_type = Column(String(100), nullable=False, index=True)  # auth_failure, urgency, url_risk, domain_anomaly, etc.
    severity = Column(String(20), nullable=False)  # low, medium, high, critical
    weight = Column(Float, default=0.0, nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    evidence_value = Column(Text, nullable=True)

    scan_result = relationship("ScanResult", back_populates="indicators")


class UrlIntelligence(Base):
    __tablename__ = "url_intelligence"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id", ondelete="CASCADE"), nullable=False, index=True)

    original_url = Column(Text, nullable=False)
    normalized_url = Column(Text, nullable=False)
    domain = Column(String(255), nullable=False, index=True)
    resolved_ip = Column(String(64), nullable=True)
    is_blocked_ssrf = Column(Boolean, default=False, nullable=False)

    # Reputation results (explicitly stores status: available/clean/malicious/unavailable)
    virustotal_status = Column(String(50), default="unavailable", nullable=False)
    virustotal_malicious_count = Column(Integer, nullable=True)
    virustotal_total_engines = Column(Integer, nullable=True)

    urlhaus_status = Column(String(50), default="unavailable", nullable=False)
    urlhaus_threat = Column(String(255), nullable=True)

    dns_records = Column(JSON, nullable=True)
    whois_info = Column(JSON, nullable=True)
    ssl_info = Column(JSON, nullable=True)
    domain_age_days = Column(Integer, nullable=True)
    redirect_chain = Column(JSON, nullable=True)

    risk_level = Column(String(30), default="unknown", nullable=False)  # clean, low, medium, high, critical, unknown
    risk_reasons = Column(JSON, nullable=True)
    checked_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    email = relationship("Email", back_populates="urls")


class IpGeolocation(Base):
    __tablename__ = "ip_geolocation"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id", ondelete="CASCADE"), nullable=False, index=True)

    ip_address = Column(String(64), nullable=False, index=True)
    ip_role = Column(String(50), default="relay", nullable=False)  # originating_candidate, relay
    is_public = Column(Boolean, default=True, nullable=False)

    country = Column(String(128), nullable=True)
    country_code = Column(String(10), nullable=True)
    city = Column(String(128), nullable=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    isp_or_org = Column(String(255), nullable=True)
    asn = Column(Integer, nullable=True)

    confidence_note = Column(String(512), nullable=False)
    data_status = Column(String(50), default="unavailable", nullable=False)  # resolved, unavailable, excluded_private
    looked_up_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    email = relationship("Email", back_populates="geolocations")
