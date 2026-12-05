"""IMAP email ingestion client (SSL/TLS) with encrypted credential support."""

import imaplib
from typing import List, Tuple

from app.auth.security import decrypt_credentials


def fetch_imap_raw_messages(
    host: str,
    port: int,
    use_ssl: bool,
    encrypted_creds: str,
    folder: str = "INBOX",
    max_results: int = 15,
) -> List[Tuple[str, bytes]]:
    creds = decrypt_credentials(encrypted_creds)
    username = creds["username"]
    password = creds["password"]

    if use_ssl:
        client = imaplib.IMAP4_SSL(host, port, timeout=15)
    else:
        client = imaplib.IMAP4(host, port, timeout=15)

    try:
        client.login(username, password)
        status, _ = client.select(folder, readonly=True)
        if status != "OK":
            raise ValueError(f"Unable to select IMAP folder '{folder}'")

        status, data = client.search(None, "ALL")
        if status != "OK" or not data or not data[0]:
            return []

        uids = data[0].split()
        recent_uids = uids[-max_results:]
        results: List[Tuple[str, bytes]] = []

        for uid in reversed(recent_uids):
            st, msg_data = client.fetch(uid, "(RFC822)")
            if st == "OK" and msg_data:
                for part in msg_data:
                    if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                        results.append((uid.decode("utf-8", errors="replace"), bytes(part[1])))
                        break
        return results
    finally:
        try:
            client.logout()
        except Exception:
            pass
