"""Export all SQLAlchemy models for metadata registration."""

from app.models.user import User, ConnectedAccount
from app.models.email import Email, EmailHeader, Attachment
from app.models.analysis import ScanResult, ThreatIndicator, UrlIntelligence, IpGeolocation
from app.models.forensics import ForensicInvestigation, EvidenceRecord, AuditLog, Notification

__all__ = [
    "User",
    "ConnectedAccount",
    "Email",
    "EmailHeader",
    "Attachment",
    "ScanResult",
    "ThreatIndicator",
    "UrlIntelligence",
    "IpGeolocation",
    "ForensicInvestigation",
    "EvidenceRecord",
    "AuditLog",
    "Notification",
]
