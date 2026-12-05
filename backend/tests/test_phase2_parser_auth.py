"""Phase 2 tests: email parsing, header extraction, SPF/DKIM/DMARC, attachment hashing, and auth."""

from email.message import EmailMessage
from pathlib import Path

from app.parsing.email_parser import parse_raw_email

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_parse_legitimate_email():
    raw = (FIXTURES / "legitimate.eml").read_bytes()
    parsed = parse_raw_email(raw)
    assert parsed.sender == "alice@company.com"
    assert parsed.sender_domain == "company.com"
    assert parsed.recipient == "bob@company.com"
    assert parsed.spf_result == "pass"
    assert parsed.dkim_result == "pass"
    assert parsed.dmarc_result == "pass"
    assert parsed.originating_ip == "93.184.216.34"
    assert "https://company.com/docs/roadmap" in parsed.urls
    assert len(parsed.raw_eml_sha256) == 64


def test_parse_phishing_email_and_private_ip_filtering():
    raw = (FIXTURES / "phishing.eml").read_bytes()
    parsed = parse_raw_email(raw)
    assert parsed.sender == "security@paypa1-verify-account.xyz"
    assert parsed.reply_to == "attacker-drop@proton.me"
    assert parsed.spf_result == "fail"
    assert parsed.dkim_result == "fail"
    assert parsed.dmarc_result == "fail"
    assert parsed.originating_ip == "185.220.101.4"
    assert any("paypa1-verify-account.xyz" in u for u in parsed.urls)


def test_parse_email_with_attachment_sha256():
    msg = EmailMessage()
    msg["From"] = "sender@example.com"
    msg["To"] = "user@example.com"
    msg["Subject"] = "Invoice Attached"
    msg["Received"] = "from internal.local (10.0.0.5) by mx.example.com (8.8.8.8); Thu, 04 Dec 2026 12:00:00 +0000"
    msg.set_content("See attached invoice.")
    msg.add_attachment(b"MZfake-exe-payload", maintype="application", subtype="octet-stream", filename="invoice.exe")

    parsed = parse_raw_email(msg.as_bytes())
    assert len(parsed.attachments) == 1
    att = parsed.attachments[0]
    assert att.filename == "invoice.exe"
    assert att.is_executable_or_macro is True
    assert len(att.sha256) == 64
    # Private IP 10.0.0.5 must be excluded from public originating IP
    assert parsed.originating_ip == "8.8.8.8"


def test_auth_register_login_and_me(client):
    reg = client.post(
        "/api/auth/register",
        json={"email": "analyst@example.com", "full_name": "SOC Analyst", "password": "StrongPassword123!"},
    )
    assert reg.status_code == 201
    data = reg.json()
    assert "access_token" in data
    token = data["access_token"]

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "analyst@example.com"

    login = client.post(
        "/api/auth/login",
        json={"email": "analyst@example.com", "password": "StrongPassword123!"},
    )
    assert login.status_code == 200
    assert "access_token" in login.json()
