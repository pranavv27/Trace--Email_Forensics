"""Gmail OAuth 2.0 (read-only) integration with token refresh and secure credential handling."""

import base64
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build

from app.auth.security import decrypt_credentials, encrypt_credentials
from app.config import get_settings

logger = logging.getLogger("sentinelmail.gmail")

GMAIL_READONLY_SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]


def _client_config() -> Dict[str, Any]:
    settings = get_settings()
    if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
        raise ValueError(
            "Gmail OAuth is not configured. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in .env."
        )
    return {
        "web": {
            "client_id": settings.GOOGLE_CLIENT_ID,
            "client_secret": settings.GOOGLE_CLIENT_SECRET,
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "redirect_uris": [settings.GOOGLE_REDIRECT_URI],
        }
    }


def get_gmail_auth_url(state: str) -> str:
    settings = get_settings()
    flow = Flow.from_client_config(
        _client_config(),
        scopes=GMAIL_READONLY_SCOPES,
        redirect_uri=settings.GOOGLE_REDIRECT_URI,
    )
    auth_url, _ = flow.authorization_url(
        access_type="offline",
        include_granted_scopes="true",
        prompt="consent",
        state=state,
    )
    return auth_url


def exchange_gmail_code(code: str) -> Tuple[str, str, Optional[datetime]]:
    """Exchange authorization code for encrypted credentials and user email address."""
    settings = get_settings()
    flow = Flow.from_client_config(
        _client_config(),
        scopes=GMAIL_READONLY_SCOPES,
        redirect_uri=settings.GOOGLE_REDIRECT_URI,
    )
    flow.fetch_token(code=code)
    creds = flow.credentials

    service = build("gmail", "v1", credentials=creds, cache_discovery=False)
    profile = service.users().getProfile(userId="me").execute()
    email_address = profile.get("emailAddress", "gmail-user@gmail.com")

    cred_payload = {
        "token": creds.token,
        "refresh_token": creds.refresh_token,
        "token_uri": creds.token_uri,
        "client_id": creds.client_id,
        "client_secret": creds.client_secret,
        "scopes": list(creds.scopes or GMAIL_READONLY_SCOPES),
        "expiry": creds.expiry.isoformat() if creds.expiry else None,
    }
    encrypted = encrypt_credentials(cred_payload)
    expiry_dt = creds.expiry.replace(tzinfo=timezone.utc) if creds.expiry and creds.expiry.tzinfo is None else creds.expiry
    return email_address, encrypted, expiry_dt


def fetch_gmail_raw_messages(
    encrypted_creds: str,
    max_results: int = 15,
) -> Tuple[List[Tuple[str, bytes]], str, Optional[datetime]]:
    """Fetch raw RFC 5322 emails from Gmail, refreshing OAuth token if expired."""
    data = decrypt_credentials(encrypted_creds)
    expiry = datetime.fromisoformat(data["expiry"]) if data.get("expiry") else None
    creds = Credentials(
        token=data.get("token"),
        refresh_token=data.get("refresh_token"),
        token_uri=data.get("token_uri", "https://oauth2.googleapis.com/token"),
        client_id=data.get("client_id"),
        client_secret=data.get("client_secret"),
        scopes=data.get("scopes", GMAIL_READONLY_SCOPES),
        expiry=expiry,
    )

    updated_encrypted = encrypted_creds
    if creds.expired and creds.refresh_token:
        logger.info("Refreshing expired Gmail OAuth access token.")
        creds.refresh(GoogleRequest())
        data["token"] = creds.token
        data["expiry"] = creds.expiry.isoformat() if creds.expiry else None
        updated_encrypted = encrypt_credentials(data)

    service = build("gmail", "v1", credentials=creds, cache_discovery=False)
    list_resp = service.users().messages().list(userId="me", maxResults=max_results).execute()
    messages_meta = list_resp.get("messages", [])

    raw_items: List[Tuple[str, bytes]] = []
    for item in messages_meta:
        msg_id = item["id"]
        msg = service.users().messages().get(userId="me", id=msg_id, format="raw").execute()
        raw_b64 = msg.get("raw", "")
        if raw_b64:
            raw_bytes = base64.urlsafe_b64decode(raw_b64.encode("ascii"))
            raw_items.append((msg_id, raw_bytes))

    new_expiry = creds.expiry.replace(tzinfo=timezone.utc) if creds.expiry and creds.expiry.tzinfo is None else creds.expiry
    return raw_items, updated_encrypted, new_expiry
