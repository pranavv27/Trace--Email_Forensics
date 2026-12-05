# SentinelMail Forensics — AI-Powered Email Threat Detection, Geolocation & Digital Forensics Platform

A full-stack cybersecurity platform for ingesting emails (Gmail OAuth 2.0 read-only, IMAP, or `.eml` upload), parsing RFC 5322 headers and authentication records (SPF/DKIM/DMARC), classifying threats with an explainable ML pipeline, inspecting URLs with SSRF protection, geolocating public SMTP hops with MaxMind GeoLite2, and generating SHA-256-hashed forensic investigations and PDF reports.

## Architecture
- **Backend**: Python 3.11, FastAPI, SQLAlchemy 2.0 (SQLite dev / PostgreSQL prod), Pydantic v2, Scikit-learn, ReportLab, GeoIP2, dnspython, python-whois.
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Leaflet, Lucide Icons.
- **Documentation**: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick Start (Local Development)

### 1. Configure Environment
```bash
cp .env.example .env
# Edit .env and set SECRET_KEY and TOKEN_ENCRYPTION_KEY
```

### 2. Backend Setup & ML Model Training
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Train & evaluate the TF-IDF + LogisticRegression classifier (writes ml_models/metrics.json)
python -m ml_pipeline.train_and_evaluate --out ./ml_models

# Start FastAPI server
uvicorn app.main:app --reload --port 8000
```
API docs are available at `http://localhost:8000/docs`.

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser, register an analyst account, and start scanning emails or built-in test fixtures.

## Optional External Integrations
All external integrations degrade gracefully when credentials are not configured, and the UI/API explicitly distinguish **unavailable** from **clean**:
- **Gmail OAuth 2.0 (Read-Only)**: Create OAuth Web Client credentials in Google Cloud Console with scope `https://www.googleapis.com/auth/gmail.readonly` and redirect URI `http://localhost:8000/api/accounts/gmail/callback`. Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in `.env`.
- **VirusTotal**: Set `VIRUSTOTAL_API_KEY` in `.env`.
- **URLhaus**: Works without a key or with `URLHAUS_API_KEY` in `.env`.
- **MaxMind GeoLite2**: Download `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` from MaxMind and set `GEOIP_CITY_DB_PATH` / `GEOIP_ASN_DB_PATH` in `.env`.

## Running Tests
```bash
cd backend
pytest -v
```

## Docker Deployment
```bash
docker compose up --build
```
