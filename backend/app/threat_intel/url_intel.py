"""SSRF-safe URL & Domain Threat Intelligence engine (DNS, WHOIS, SSL, VirusTotal, URLhaus)."""

import base64
import ipaddress
import logging
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

import dns.resolver
import httpx
import whois

from app.config import get_settings

logger = logging.getLogger("sentinelmail.threat_intel")

BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "metadata.google.internal"}


def is_ip_safe_public(ip_str: str) -> bool:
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


def normalize_url(raw_url: str) -> Tuple[str, str, int]:
    """Normalize URL and return (normalized_url, hostname, port)."""
    parsed = urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme}")
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise ValueError("URL missing hostname")
    port = parsed.port or (443 if scheme == "https" else 80)
    netloc = hostname if parsed.port is None else f"{hostname}:{port}"
    normalized = urlunparse((scheme, netloc, parsed.path or "/", parsed.params, parsed.query, ""))
    return normalized, hostname, port


def resolve_and_check_ssrf(hostname: str) -> Tuple[Optional[str], bool, Optional[str]]:
    """Resolve hostname and verify all IPs are public (SSRF protection)."""
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
        return None, True, f"Blocked internal/reserved hostname: {hostname}"

    # Check if hostname is already an IP literal
    try:
        ipaddress.ip_address(hostname)
        if not is_ip_safe_public(hostname):
            return hostname, True, f"Blocked private/reserved IP address: {hostname}"
        return hostname, False, None
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        ips = list({info[4][0] for info in infos if info[4]})
        if not ips:
            return None, False, "DNS resolution returned no addresses"
        for ip_addr in ips:
            if not is_ip_safe_public(ip_addr):
                return ip_addr, True, f"DNS resolved to private/reserved IP: {ip_addr}"
        return ips[0], False, None
    except socket.gaierror as exc:
        return None, False, f"DNS resolution failed: {exc}"


def lookup_dns_records(domain: str) -> Dict[str, Any]:
    records: Dict[str, Any] = {"A": [], "MX": [], "TXT": []}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0
    for rtype in ("A", "MX", "TXT"):
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = [str(r).strip('"') for r in answers][:10]
        except Exception:
            records[rtype] = []
    return records


def lookup_whois(domain: str) -> Tuple[Dict[str, Any], Optional[int]]:
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        age_days: Optional[int] = None
        creation_iso: Optional[str] = None
        if isinstance(creation, datetime):
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            age_days = max(0, (datetime.now(timezone.utc) - creation).days)
            creation_iso = creation.isoformat()
        return {
            "registrar": getattr(w, "registrar", None),
            "creation_date": creation_iso,
            "country": getattr(w, "country", None),
            "status": "available",
        }, age_days
    except Exception as exc:
        return {"status": "unavailable", "error": str(exc)}, None


def inspect_ssl_cert(hostname: str, port: int = 443) -> Dict[str, Any]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", [])) if cert else {}
                subject = dict(x[0] for x in cert.get("subject", [])) if cert else {}
                return {
                    "status": "valid",
                    "issuer_cn": issuer.get("commonName"),
                    "issuer_org": issuer.get("organizationName"),
                    "subject_cn": subject.get("commonName"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                }
    except Exception as exc:
        return {"status": "unavailable", "error": str(exc)}


def query_virustotal(url: str) -> Tuple[str, Optional[int], Optional[int]]:
    settings = get_settings()
    if not settings.VIRUSTOTAL_API_KEY:
        return "unavailable", None, None

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    headers = {"x-apikey": settings.VIRUSTOTAL_API_KEY}
    try:
        with httpx.Client(timeout=settings.URL_FETCH_TIMEOUT_SECONDS) as client:
            resp = client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
                total = sum(int(v) for v in stats.values()) if stats else 0
                status = "malicious" if malicious > 0 else "clean"
                return status, malicious, total
            if resp.status_code == 404:
                return "not_found", 0, 0
            return "unavailable", None, None
    except Exception as exc:
        logger.warning("VirusTotal query failed: %s", exc)
        return "unavailable", None, None


def query_urlhaus(url: str) -> Tuple[str, Optional[str]]:
    settings = get_settings()
    headers = {}
    if settings.URLHAUS_API_KEY:
        headers["Auth-Key"] = settings.URLHAUS_API_KEY
    try:
        with httpx.Client(timeout=settings.URL_FETCH_TIMEOUT_SECONDS) as client:
            resp = client.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
                headers=headers,
            )
            if resp.status_code == 200:
                data = resp.json()
                q_status = data.get("query_status")
                if q_status == "ok":
                    return "malicious", data.get("threat") or "malware_download"
                if q_status == "no_results":
                    return "clean", None
            return "unavailable", None
    except Exception as exc:
        logger.warning("URLhaus query failed: %s", exc)
        return "unavailable", None


@dataclass
class UrlIntelResult:
    original_url: str
    normalized_url: str
    domain: str
    resolved_ip: Optional[str]
    is_blocked_ssrf: bool
    virustotal_status: str
    virustotal_malicious_count: Optional[int]
    virustotal_total_engines: Optional[int]
    urlhaus_status: str
    urlhaus_threat: Optional[str]
    dns_records: Dict[str, Any] = field(default_factory=dict)
    whois_info: Dict[str, Any] = field(default_factory=dict)
    ssl_info: Dict[str, Any] = field(default_factory=dict)
    domain_age_days: Optional[int] = None
    redirect_chain: List[str] = field(default_factory=list)
    risk_level: str = "unknown"
    risk_reasons: List[str] = field(default_factory=list)


def analyze_url(raw_url: str, perform_network_lookups: bool = True) -> UrlIntelResult:
    """Safely analyze a URL with SSRF protection and threat intelligence."""
    try:
        norm_url, domain, port = normalize_url(raw_url)
    except ValueError as exc:
        return UrlIntelResult(
            original_url=raw_url,
            normalized_url=raw_url,
            domain="",
            resolved_ip=None,
            is_blocked_ssrf=True,
            virustotal_status="unavailable",
            virustotal_malicious_count=None,
            virustotal_total_engines=None,
            urlhaus_status="unavailable",
            urlhaus_threat=None,
            risk_level="high",
            risk_reasons=[str(exc)],
        )

    resolved_ip, is_ssrf, ssrf_reason = resolve_and_check_ssrf(domain)
    if is_ssrf:
        return UrlIntelResult(
            original_url=raw_url,
            normalized_url=norm_url,
            domain=domain,
            resolved_ip=resolved_ip,
            is_blocked_ssrf=True,
            virustotal_status="unavailable",
            virustotal_malicious_count=None,
            virustotal_total_engines=None,
            urlhaus_status="unavailable",
            urlhaus_threat=None,
            risk_level="high",
            risk_reasons=[ssrf_reason or "Blocked by SSRF protection"],
        )

    risk_reasons: List[str] = []
    if ssrf_reason:
        risk_reasons.append(ssrf_reason)

    dns_records: Dict[str, Any] = {}
    whois_info: Dict[str, Any] = {"status": "unavailable"}
    ssl_info: Dict[str, Any] = {"status": "unavailable"}
    domain_age_days: Optional[int] = None
    vt_status, vt_mal, vt_tot = "unavailable", None, None
    uh_status, uh_threat = "unavailable", None

    if perform_network_lookups:
        dns_records = lookup_dns_records(domain)
        whois_info, domain_age_days = lookup_whois(domain)
        if urlparse(norm_url).scheme == "https":
            ssl_info = inspect_ssl_cert(domain, port)
        vt_status, vt_mal, vt_tot = query_virustotal(norm_url)
        uh_status, uh_threat = query_urlhaus(norm_url)

    # Assess risk
    if vt_status == "malicious" or uh_status == "malicious":
        risk_level = "critical"
        if vt_status == "malicious":
            risk_reasons.append(f"VirusTotal flagged by {vt_mal}/{vt_tot} engines")
        if uh_status == "malicious":
            risk_reasons.append(f"URLhaus flagged threat: {uh_threat}")
    elif domain_age_days is not None and domain_age_days < 30:
        risk_level = "high"
        risk_reasons.append(f"Newly registered domain ({domain_age_days} days old)")
    elif urlparse(norm_url).scheme == "http":
        risk_level = "medium"
        risk_reasons.append("Unencrypted HTTP URL")
    elif vt_status == "clean" or uh_status == "clean":
        risk_level = "clean"
        risk_reasons.append("No malicious hits in queried threat feeds")
    else:
        risk_level = "low"
        risk_reasons.append("Threat intel feeds unavailable or unconfigured; no local anomalies found")

    return UrlIntelResult(
        original_url=raw_url,
        normalized_url=norm_url,
        domain=domain,
        resolved_ip=resolved_ip,
        is_blocked_ssrf=False,
        virustotal_status=vt_status,
        virustotal_malicious_count=vt_mal,
        virustotal_total_engines=vt_tot,
        urlhaus_status=uh_status,
        urlhaus_threat=uh_threat,
        dns_records=dns_records,
        whois_info=whois_info,
        ssl_info=ssl_info,
        domain_age_days=domain_age_days,
        redirect_chain=[],
        risk_level=risk_level,
        risk_reasons=risk_reasons,
    )
