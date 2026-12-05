"""Dedicated RFC 5322 / MIME Email Parsing Engine."""

import email
import hashlib
import html
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.header import decode_header
from email.utils import getaddresses, parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple

URL_REGEX = re.compile(
    r"https?://[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)
HREF_REGEX = re.compile(
    r'href\s*=\s*["\'](https?://[^"\']+)["\']',
    re.IGNORECASE,
)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_REGEX = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b")

DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".scr", ".pif", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".ps1", ".msi", ".msp", ".hta",
    ".docm", ".xlsm", ".pptm", ".iso", ".img", ".lnk", ".dll",
}


@dataclass
class ParsedAttachment:
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    is_executable_or_macro: bool


@dataclass
class ParsedReceivedHop:
    raw: str
    position: int
    ips: List[str] = field(default_factory=list)
    public_ips: List[str] = field(default_factory=list)
    from_host: Optional[str] = None
    by_host: Optional[str] = None
    timestamp_utc: Optional[str] = None


@dataclass
class ParsedEmail:
    sender: str
    sender_domain: Optional[str]
    recipient: str
    reply_to: Optional[str]
    return_path: Optional[str]
    subject: str
    message_id: Optional[str]
    sent_at: Optional[datetime]
    body_text: str
    body_html_sanitized: str
    snippet: str
    spf_result: str
    dkim_result: str
    dmarc_result: str
    originating_ip: Optional[str]
    all_public_ips: List[str]
    received_hops: List[ParsedReceivedHop]
    urls: List[str]
    attachments: List[ParsedAttachment]
    headers: List[Tuple[str, str]]
    mime_structure: List[str]
    raw_eml_sha256: str
    raw_eml_content: str


def _decode_header_value(value: Optional[str]) -> str:
    if not value:
        return ""
    parts = decode_header(value)
    decoded_chunks = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            try:
                decoded_chunks.append(chunk.decode(charset or "utf-8", errors="replace"))
            except LookupError:
                decoded_chunks.append(chunk.decode("utf-8", errors="replace"))
        else:
            decoded_chunks.append(str(chunk))
    return "".join(decoded_chunks).strip()


def _extract_email_address(header_val: Optional[str]) -> str:
    if not header_val:
        return ""
    addrs = getaddresses([header_val])
    if addrs:
        name, addr = addrs[0]
        if addr:
            return addr.strip()
    return header_val.strip()


def _extract_domain(email_addr: str) -> Optional[str]:
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].strip().lower().rstrip(">")
    return None


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _sanitize_html(raw_html: str) -> str:
    if not raw_html:
        return ""
    # Remove script/style blocks and inline event handlers
    cleaned = re.sub(r"<(script|style|iframe|object|embed)[^>]*>.*?</\1>", "", raw_html, flags=re.I | re.S)
    cleaned = re.sub(r"\son\w+\s*=\s*(['\"]).*?\1", "", cleaned, flags=re.I | re.S)
    return cleaned


def _html_to_text(raw_html: str) -> str:
    cleaned = _sanitize_html(raw_html)
    text = re.sub(r"<br\s*/?>", "\n", cleaned, flags=re.I)
    text = re.sub(r"</p>|</div>|</tr>|</li>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"[ \t]+", " ", text).strip()


def _parse_auth_results(headers: List[Tuple[str, str]]) -> Dict[str, str]:
    results = {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"}
    for name, val in headers:
        lname = name.lower()
        lval = val.lower()
        if lname == "authentication-results":
            for proto in ("spf", "dkim", "dmarc"):
                m = re.search(rf"\b{proto}\s*=\s*([a-z0-9_-]+)", lval)
                if m and results[proto] == "unknown":
                    results[proto] = m.group(1)
        elif lname == "received-spf" and results["spf"] == "unknown":
            m = re.match(r"^\s*([a-z0-9_-]+)", lval)
            if m:
                results["spf"] = m.group(1)
    return results


def _parse_received_hops(headers: List[Tuple[str, str]]) -> Tuple[List[ParsedReceivedHop], Optional[str], List[str]]:
    hops: List[ParsedReceivedHop] = []
    received_headers = [(i, v) for i, (k, v) in enumerate(headers) if k.lower() == "received"]

    all_public_ips: List[str] = []
    seen_ips = set()

    for idx, (_, raw_val) in enumerate(received_headers):
        candidates = IPV4_REGEX.findall(raw_val) + IPV6_REGEX.findall(raw_val)
        valid_ips: List[str] = []
        pub_ips: List[str] = []
        for c in candidates:
            try:
                ip_obj = ipaddress.ip_address(c)
                ip_norm = str(ip_obj)
                if ip_norm not in valid_ips:
                    valid_ips.append(ip_norm)
                if _is_public_ip(ip_norm):
                    if ip_norm not in pub_ips:
                        pub_ips.append(ip_norm)
                    if ip_norm not in seen_ips:
                        seen_ips.add(ip_norm)
                        all_public_ips.append(ip_norm)
            except ValueError:
                continue

        from_m = re.search(r"\bfrom\s+([^\s\(\);]+)", raw_val, re.I)
        by_m = re.search(r"\bby\s+([^\s\(\);]+)", raw_val, re.I)
        ts_str: Optional[str] = None
        if ";" in raw_val:
            date_part = raw_val.rsplit(";", 1)[-1].strip()
            try:
                dt = parsedate_to_datetime(date_part)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                ts_str = dt.astimezone(timezone.utc).isoformat()
            except Exception:
                ts_str = None

        hops.append(
            ParsedReceivedHop(
                raw=raw_val,
                position=idx,
                ips=valid_ips,
                public_ips=pub_ips,
                from_host=from_m.group(1) if from_m else None,
                by_host=by_m.group(1) if by_m else None,
                timestamp_utc=ts_str,
            )
        )

    # Received headers are ordered newest-first (top) to oldest/originating-first (bottom).
    # The earliest hop with a public IP is the best originating IP candidate.
    originating_ip = None
    for hop in reversed(hops):
        if hop.public_ips:
            originating_ip = hop.public_ips[0]
            break

    return hops, originating_ip, all_public_ips


def _extract_urls(text: str, html_body: str) -> List[str]:
    found = []
    seen = set()
    for match in HREF_REGEX.findall(html_body or "") + URL_REGEX.findall(text or "") + URL_REGEX.findall(html_body or ""):
        cleaned = match.rstrip(".,;:!?)\"'<>")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)
    return found


def parse_raw_email(raw_bytes: bytes) -> ParsedEmail:
    """Parse raw RFC 5322 email bytes into a structured ParsedEmail object."""
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    raw_str = raw_bytes.decode("utf-8", errors="replace")

    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    headers: List[Tuple[str, str]] = [
        (k, _decode_header_value(str(v))) for k, v in msg.items()
    ]

    sender = _extract_email_address(_decode_header_value(msg.get("From"))) or "unknown@unknown"
    sender_domain = _extract_domain(sender)
    recipient = _extract_email_address(_decode_header_value(msg.get("To")))
    reply_to = _extract_email_address(_decode_header_value(msg.get("Reply-To"))) or None
    return_path = _extract_email_address(_decode_header_value(msg.get("Return-Path"))) or None
    subject = _decode_header_value(msg.get("Subject")) or "(No Subject)"
    message_id = _decode_header_value(msg.get("Message-ID")) or None

    sent_at: Optional[datetime] = None
    date_hdr = msg.get("Date")
    if date_hdr:
        try:
            dt = parsedate_to_datetime(str(date_hdr))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            sent_at = dt.astimezone(timezone.utc)
        except Exception:
            sent_at = None

    body_text_parts: List[str] = []
    body_html_parts: List[str] = []
    attachments: List[ParsedAttachment] = []
    mime_structure: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            mime_structure.append(ctype)
            disp = str(part.get("Content-Disposition") or "").lower()
            filename = part.get_filename()

            if filename or "attachment" in disp:
                payload = part.get_payload(decode=True) or b""
                fname = _decode_header_value(filename) if filename else "unnamed_attachment"
                ext = ""
                if "." in fname:
                    ext = "." + fname.rsplit(".", 1)[-1].lower()
                attachments.append(
                    ParsedAttachment(
                        filename=fname,
                        content_type=ctype,
                        size_bytes=len(payload),
                        sha256=hashlib.sha256(payload).hexdigest(),
                        is_executable_or_macro=(ext in DANGEROUS_EXTENSIONS),
                    )
                )
            elif ctype == "text/plain" and "attachment" not in disp:
                payload = part.get_payload(decode=True)
                if payload is not None:
                    charset = part.get_content_charset() or "utf-8"
                    body_text_parts.append(payload.decode(charset, errors="replace"))
            elif ctype == "text/html" and "attachment" not in disp:
                payload = part.get_payload(decode=True)
                if payload is not None:
                    charset = part.get_content_charset() or "utf-8"
                    body_html_parts.append(payload.decode(charset, errors="replace"))
    else:
        ctype = msg.get_content_type()
        mime_structure.append(ctype)
        payload = msg.get_payload(decode=True)
        if payload is not None:
            charset = msg.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, errors="replace")
            if ctype == "text/html":
                body_html_parts.append(decoded)
            else:
                body_text_parts.append(decoded)

    body_html_raw = "\n".join(body_html_parts).strip()
    body_html_sanitized = _sanitize_html(body_html_raw)
    body_text = "\n".join(body_text_parts).strip()
    if not body_text and body_html_sanitized:
        body_text = _html_to_text(body_html_sanitized)

    snippet = re.sub(r"\s+", " ", body_text).strip()[:300]
    auth_res = _parse_auth_results(headers)
    received_hops, originating_ip, all_public_ips = _parse_received_hops(headers)
    urls = _extract_urls(body_text, body_html_raw)

    return ParsedEmail(
        sender=sender,
        sender_domain=sender_domain,
        recipient=recipient,
        reply_to=reply_to,
        return_path=return_path,
        subject=subject,
        message_id=message_id,
        sent_at=sent_at,
        body_text=body_text,
        body_html_sanitized=body_html_sanitized,
        snippet=snippet,
        spf_result=auth_res["spf"],
        dkim_result=auth_res["dkim"],
        dmarc_result=auth_res["dmarc"],
        originating_ip=originating_ip,
        all_public_ips=all_public_ips,
        received_hops=received_hops,
        urls=urls,
        attachments=attachments,
        headers=headers,
        mime_structure=mime_structure,
        raw_eml_sha256=raw_sha256,
        raw_eml_content=raw_str,
    )
