"""Tests for ML classification, SSRF protection, threat intel, geolocation, forensics, PDF reports, and APIs."""

from unittest.mock import patch

from app.geolocation.geo_service import lookup_ip_geolocation
from app.threat_intel.url_intel import analyze_url


def _register_and_get_headers(client):
    resp = client.post(
        "/api/auth/register",
        json={"email": "secops@example.com", "full_name": "SecOps Lead", "password": "SecurePassword123!"},
    )
    assert resp.status_code == 201
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_ssrf_protection_blocks_private_and_localhost():
    for bad_url in [
        "http://localhost:8000/admin",
        "http://127.0.0.1/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.10/login",
        "http://internal.local/panel",
    ]:
        res = analyze_url(bad_url, perform_network_lookups=False)
        assert res.is_blocked_ssrf is True
        assert res.risk_level == "high"


def test_url_intel_mocked_virustotal_and_urlhaus():
    with (
        patch("app.threat_intel.url_intel.resolve_and_check_ssrf", return_value=("93.184.216.34", False, None)),
        patch("app.threat_intel.url_intel.lookup_dns_records", return_value={"A": ["93.184.216.34"], "MX": [], "TXT": []}),
        patch("app.threat_intel.url_intel.lookup_whois", return_value=({"status": "available"}, 1200)),
        patch("app.threat_intel.url_intel.inspect_ssl_cert", return_value={"status": "valid"}),
        patch("app.threat_intel.url_intel.query_virustotal", return_value=("malicious", 12, 70)),
        patch("app.threat_intel.url_intel.query_urlhaus", return_value=("clean", None)),
    ):
        res = analyze_url("https://evil-phish-example.com/login", perform_network_lookups=True)
        assert res.is_blocked_ssrf is False
        assert res.virustotal_status == "malicious"
        assert res.virustotal_malicious_count == 12
        assert res.risk_level == "critical"


def test_geolocation_excludes_private_ips_and_handles_unavailable_db():
    priv = lookup_ip_geolocation("10.0.0.1", ip_role="relay")
    assert priv.is_public is False
    assert priv.data_status == "excluded_private"

    pub = lookup_ip_geolocation("8.8.8.8", ip_role="originating_candidate")
    assert pub.is_public is True
    assert pub.data_status in ("unavailable", "resolved")
    assert "does NOT identify the exact physical location" in pub.confidence_note


def test_end_to_end_fixture_scan_forensics_pdf_and_dashboard(client):
    headers = _register_and_get_headers(client)

    # Scan legitimate fixture
    r_legit = client.post("/api/emails/scan-fixture/legitimate?perform_network_lookups=false", headers=headers)
    assert r_legit.status_code == 200
    assert r_legit.json()["category"] == "Safe"
    assert r_legit.json()["risk_score"] < 25.0

    # Scan phishing fixture
    r_phish = client.post("/api/emails/scan-fixture/phishing?perform_network_lookups=false", headers=headers)
    assert r_phish.status_code == 200
    assert r_phish.json()["category"] in ("Phishing", "Suspicious")
    assert r_phish.json()["risk_score"] >= 45.0

    # Scan attachment fixture
    r_att = client.post("/api/emails/scan-fixture/attachment?perform_network_lookups=false", headers=headers)
    assert r_att.status_code == 200
    assert r_att.json()["category"] == "Malicious"

    # Dashboard overview
    ov = client.get("/api/dashboard/overview", headers=headers)
    assert ov.status_code == 200
    assert ov.json()["totals"]["total_emails"] == 3

    # Forensics list + detail + PDF download
    invs = client.get("/api/forensics", headers=headers)
    assert invs.status_code == 200
    assert len(invs.json()) == 3
    uid = invs.json()[0]["investigation_uid"]

    inv_detail = client.get(f"/api/forensics/{uid}", headers=headers)
    assert inv_detail.status_code == 200
    assert "NOT constitute legally admissible" in inv_detail.json()["disclaimer"]

    pdf_resp = client.get(f"/api/forensics/{uid}/pdf", headers=headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content[:4] == b"%PDF"

    # Notifications & Audit logs
    notifs = client.get("/api/notifications", headers=headers)
    assert notifs.status_code == 200
    assert len(notifs.json()) >= 2

    audits = client.get("/api/audit-logs", headers=headers)
    assert audits.status_code == 200
    assert len(audits.json()) >= 3


def test_imap_account_connect_and_disconnect(client):
    headers = _register_and_get_headers(client)
    res = client.post(
        "/api/accounts/imap",
        headers=headers,
        json={
            "email_address": "analyst@imap.example.com",
            "imap_host": "imap.example.com",
            "imap_port": 993,
            "imap_use_ssl": True,
            "username": "analyst@imap.example.com",
            "password": "app-password-secret",
        },
    )
    assert res.status_code == 200
    acc = res.json()
    assert acc["provider"] == "imap"
    assert acc["status"] == "connected"
    assert "password" not in acc

    del_res = client.delete(f"/api/accounts/{acc['id']}", headers=headers)
    assert del_res.status_code == 200
