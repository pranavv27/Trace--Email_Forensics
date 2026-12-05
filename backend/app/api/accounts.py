"""Connected Accounts API router: Gmail OAuth 2.0, IMAP, sync, and disconnect."""

from datetime import datetime, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.auth.security import create_access_token, encrypt_credentials, get_current_user
from app.config import get_settings
from app.database import get_db
from app.ingestion.gmail_client import (
    exchange_gmail_code,
    fetch_gmail_raw_messages,
    get_gmail_auth_url,
)
from app.ingestion.imap_client import fetch_imap_raw_messages
from app.ingestion.service import persist_parsed_email
from app.models.forensics import AuditLog, Notification
from app.models.user import ConnectedAccount, User
from app.schemas.accounts import (
    ConnectedAccountOut,
    GmailAuthUrlOut,
    ImapConnectRequest,
    SyncResponseOut,
)

router = APIRouter(prefix="/api/accounts", tags=["Email Accounts"])


@router.get("", response_model=List[ConnectedAccountOut])
def list_accounts(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return (
        db.query(ConnectedAccount)
        .filter(ConnectedAccount.user_id == current_user.id)
        .order_by(ConnectedAccount.created_at.desc())
        .all()
    )


@router.get("/gmail/auth-url", response_model=GmailAuthUrlOut)
def gmail_auth_url(current_user: User = Depends(get_current_user)):
    settings = get_settings()
    if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
        return GmailAuthUrlOut(
            auth_url="",
            configured=False,
            message="Gmail OAuth is not configured on the server. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in .env.",
        )
    state_token = create_access_token({"sub": str(current_user.id), "purpose": "gmail_oauth"})
    url = get_gmail_auth_url(state=state_token)
    return GmailAuthUrlOut(auth_url=url, configured=True)


@router.get("/gmail/callback")
def gmail_callback(
    code: str = Query(...),
    state: str = Query(...),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    try:
        payload = jwt.decode(state, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        if payload.get("purpose") != "gmail_oauth":
            raise HTTPException(status_code=400, detail="Invalid OAuth state")
        user_id = int(payload["sub"])
    except (JWTError, ValueError, KeyError):
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    try:
        email_address, encrypted_creds, expiry_dt = exchange_gmail_code(code)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Gmail OAuth token exchange failed: {exc}")

    account = (
        db.query(ConnectedAccount)
        .filter(
            ConnectedAccount.user_id == user.id,
            ConnectedAccount.provider == "gmail",
            ConnectedAccount.email_address == email_address,
        )
        .first()
    )
    if account:
        account.encrypted_credentials = encrypted_creds
        account.token_expires_at = expiry_dt
        account.status = "connected"
        account.last_error = None
    else:
        account = ConnectedAccount(
            user_id=user.id,
            provider="gmail",
            email_address=email_address,
            status="connected",
            encrypted_credentials=encrypted_creds,
            token_expires_at=expiry_dt,
        )
        db.add(account)

    db.add(
        AuditLog(
            user_id=user.id,
            action="gmail_account_connected",
            resource_type="connected_account",
            resource_id=email_address,
        )
    )
    db.commit()

    frontend_redirect = f"{settings.cors_origins_list[0]}/settings?gmail=connected"
    return RedirectResponse(url=frontend_redirect)


@router.post("/imap", response_model=ConnectedAccountOut)
def connect_imap(
    payload: ImapConnectRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    encrypted = encrypt_credentials(
        {"username": payload.username, "password": payload.password}
    )
    account = ConnectedAccount(
        user_id=current_user.id,
        provider="imap",
        email_address=payload.email_address.lower(),
        status="connected",
        encrypted_credentials=encrypted,
        imap_host=payload.imap_host.strip(),
        imap_port=payload.imap_port,
        imap_use_ssl=payload.imap_use_ssl,
    )
    db.add(account)
    db.flush()
    db.add(
        AuditLog(
            user_id=current_user.id,
            action="imap_account_connected",
            resource_type="connected_account",
            resource_id=str(account.id),
        )
    )
    db.commit()
    db.refresh(account)
    return account


@router.post("/{account_id}/sync", response_model=SyncResponseOut)
def sync_account(
    account_id: int,
    max_results: int = Query(default=10, ge=1, le=50),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    account = (
        db.query(ConnectedAccount)
        .filter(ConnectedAccount.id == account_id, ConnectedAccount.user_id == current_user.id)
        .first()
    )
    if not account:
        raise HTTPException(status_code=404, detail="Connected account not found")
    if account.status == "disconnected" or not account.encrypted_credentials:
        raise HTTPException(status_code=400, detail="Account is disconnected")

    account.status = "syncing"
    db.commit()

    try:
        if account.provider == "gmail":
            raw_items, updated_creds, new_expiry = fetch_gmail_raw_messages(
                account.encrypted_credentials, max_results=max_results
            )
            account.encrypted_credentials = updated_creds
            account.token_expires_at = new_expiry
        elif account.provider == "imap":
            raw_items = fetch_imap_raw_messages(
                host=account.imap_host or "",
                port=account.imap_port or 993,
                use_ssl=account.imap_use_ssl,
                encrypted_creds=account.encrypted_credentials,
                max_results=max_results,
            )
        else:
            raise ValueError(f"Unsupported provider: {account.provider}")

        ingested = 0
        # Import lazily to avoid circular imports when pipeline is wired
        from app.api.emails import run_full_analysis_on_email

        for ext_id, raw_bytes in raw_items:
            email_obj, parsed = persist_parsed_email(
                db=db,
                user=current_user,
                raw_bytes=raw_bytes,
                source=account.provider,
                account_id=account.id,
                external_id=ext_id,
            )
            if not email_obj.scan_results:
                run_full_analysis_on_email(db=db, user=current_user, email_obj=email_obj, parsed=parsed)
                ingested += 1

        account.status = "connected"
        account.last_sync_at = datetime.now(timezone.utc)
        account.last_error = None
        db.commit()

        return SyncResponseOut(
            account_id=account.id,
            status="connected",
            ingested_count=ingested,
            message=f"Successfully synced {ingested} new email(s).",
        )
    except Exception as exc:
        account.status = "error"
        account.last_error = str(exc)
        db.add(
            Notification(
                user_id=current_user.id,
                severity="high",
                event_type="scan_failed",
                title=f"Email sync failed ({account.email_address})",
                message=str(exc),
                resource_id=str(account.id),
            )
        )
        db.commit()
        raise HTTPException(status_code=502, detail=f"Sync failed: {exc}")


@router.delete("/{account_id}")
def disconnect_account(
    account_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    account = (
        db.query(ConnectedAccount)
        .filter(ConnectedAccount.id == account_id, ConnectedAccount.user_id == current_user.id)
        .first()
    )
    if not account:
        raise HTTPException(status_code=404, detail="Connected account not found")

    account.encrypted_credentials = None
    account.status = "disconnected"
    db.add(
        AuditLog(
            user_id=current_user.id,
            action="account_disconnected",
            resource_type="connected_account",
            resource_id=str(account.id),
        )
    )
    db.commit()
    return {"detail": "Account disconnected and stored credentials wiped."}
