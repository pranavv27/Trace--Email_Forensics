# Architecture Plan — SentinelMail Forensics

## 1. Existing Repository Inspection
- Repository path `C:\Users\Pranav\Email` was initialized empty.
- Verified local toolchain: Python 3.11.9, Node.js v24.18.1, npm 11.16.0, Git 2.55.0.

## 2. System Architecture
- **Frontend**: React + TypeScript + Vite + Tailwind CSS + Leaflet + Recharts/Chart-free SVG/Canvas or Recharts. Dark/light SOC aesthetic.
- **Backend**: Python 3.11 + FastAPI + Pydantic v2 + SQLAlchemy 2.0 (SQLite dev / PostgreSQL prod).
- **Security**:
  - JWT Bearer auth + bcrypt password hashing.
  - Fernet symmetric encryption at rest for OAuth refresh/access tokens and IMAP credentials.
  - Gmail OAuth 2.0 strictly scoped to `https://www.googleapis.com/auth/gmail.readonly`.
  - SSRF protection on all outbound URL/domain inspections (blocks localhost, RFC1918, link-local, loopback, reserved IPs, enforces timeouts and max response size).
  - Rate limiting middleware and strict input validation.

## 3. Core Modules
1. `auth/`: User registration, login, JWT issuance, dependency guards.
2. `ingestion/`: Gmail OAuth 2.0 flow + token refresh + disconnect; IMAP SSL/TLS ingestion; manual & background sync.
3. `parsing/`: RFC 5322 / MIME parser extracting headers, `Received` chain, public vs private IPs, SPF/DKIM/DMARC authentication-results, URLs, attachments (with SHA-256), and raw `.eml` preservation.
4. `ml/`: Reproducible TF-IDF + LogisticRegression/RandomForest pipeline + optional DistilBERT fine-tuning/inference, linguistic & structural feature extraction, explainable risk scoring (0-100) separated from model confidence.
5. `threat_intel/`: SSRF-safe URL normalization, DNS A/MX/TXT, WHOIS, SSL certificate inspection, VirusTotal & URLhaus API clients with DB caching and clear "unavailable" vs "clean" distinction.
6. `geolocation/`: MaxMind GeoLite2 City & ASN lookup, strict private/reserved IP exclusion, distinction between relay/mail-server hops and originating IPs, explicit accuracy limitations.
7. `forensics/`: Investigation engine generating unique investigation IDs, IOCs, attachment SHA-256 hashes, normalized UTC timelines, evidence integrity hashes, and audit logs.
8. `reports/`: ReportLab PDF forensic investigation report generator with explicit chain-of-custody disclaimer.
9. `notifications/`: In-app notifications for high-risk emails, suspicious URLs, scan failures, and completed investigations, streamed via SSE.
