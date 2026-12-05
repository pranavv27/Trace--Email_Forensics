"""Pydantic schemas for Connected Email Accounts (Gmail OAuth / IMAP)."""

from datetime import datetime
from typing import Optional
from pydantic import BaseModel, EmailStr, Field


class ImapConnectRequest(BaseModel):
    email_address: EmailStr
    imap_host: str = Field(min_length=3, max_length=255)
    imap_port: int = Field(default=993, ge=1, le=65535)
    imap_use_ssl: bool = True
    username: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=512)


class ConnectedAccountOut(BaseModel):
    id: int
    provider: str
    email_address: str
    status: str
    last_sync_at: Optional[datetime] = None
    last_error: Optional[str] = None
    imap_host: Optional[str] = None
    imap_port: Optional[int] = None
    imap_use_ssl: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class GmailAuthUrlOut(BaseModel):
    auth_url: str
    configured: bool
    message: Optional[str] = None


class SyncResponseOut(BaseModel):
    account_id: int
    status: str
    ingested_count: int
    message: str
