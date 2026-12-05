"""MaxMind GeoLite2 IP Geolocation Intelligence with strict public-IP filtering."""

import ipaddress
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import geoip2.database

from app.config import get_settings

logger = logging.getLogger("sentinelmail.geolocation")

LIMITATION_NOTE = (
    "IP geolocation provides approximate network/routing location only (city/country level) "
    "and does NOT identify the exact physical location of an email sender. Webmail/cloud relays "
    "reflect mail-server infrastructure rather than the sender's device."
)


@dataclass
class GeoLookupResult:
    ip_address: str
    ip_role: str  # originating_candidate, relay
    is_public: bool
    country: Optional[str] = None
    country_code: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    isp_or_org: Optional[str] = None
    asn: Optional[int] = None
    confidence_note: str = LIMITATION_NOTE
    data_status: str = "unavailable"  # resolved, unavailable, excluded_private


def is_public_ip(ip_str: str) -> bool:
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


def lookup_ip_geolocation(ip_address: str, ip_role: str = "relay") -> GeoLookupResult:
    if not is_public_ip(ip_address):
        return GeoLookupResult(
            ip_address=ip_address,
            ip_role=ip_role,
            is_public=False,
            confidence_note="Excluded from public geolocation: private, reserved, or invalid IP address.",
            data_status="excluded_private",
        )

    settings = get_settings()
    city_path = Path(settings.GEOIP_CITY_DB_PATH) if settings.GEOIP_CITY_DB_PATH else None
    asn_path = Path(settings.GEOIP_ASN_DB_PATH) if settings.GEOIP_ASN_DB_PATH else None

    country = None
    country_code = None
    city = None
    lat = None
    lon = None
    isp_or_org = None
    asn = None
    resolved_any = False

    if city_path and city_path.exists():
        try:
            with geoip2.database.Reader(str(city_path)) as reader:
                resp = reader.city(ip_address)
                country = resp.country.name
                country_code = resp.country.iso_code
                city = resp.city.name
                if resp.location.latitude is not None and resp.location.longitude is not None:
                    lat = float(resp.location.latitude)
                    lon = float(resp.location.longitude)
                resolved_any = True
        except Exception as exc:
            logger.debug("GeoLite2 City lookup failed for %s: %s", ip_address, exc)

    if asn_path and asn_path.exists():
        try:
            with geoip2.database.Reader(str(asn_path)) as reader:
                resp = reader.asn(ip_address)
                asn = resp.autonomous_system_number
                isp_or_org = resp.autonomous_system_organization
                resolved_any = True
        except Exception as exc:
            logger.debug("GeoLite2 ASN lookup failed for %s: %s", ip_address, exc)

    role_note = (
        "Earliest public IP in Received chain (originating candidate). "
        if ip_role == "originating_candidate"
        else "Intermediate mail-server relay hop. "
    )

    if not resolved_any:
        return GeoLookupResult(
            ip_address=ip_address,
            ip_role=ip_role,
            is_public=True,
            confidence_note=role_note + "MaxMind GeoLite2 database not configured or IP not present. " + LIMITATION_NOTE,
            data_status="unavailable",
        )

    return GeoLookupResult(
        ip_address=ip_address,
        ip_role=ip_role,
        is_public=True,
        country=country,
        country_code=country_code,
        city=city,
        latitude=lat,
        longitude=lon,
        isp_or_org=isp_or_org,
        asn=asn,
        confidence_note=role_note + LIMITATION_NOTE,
        data_status="resolved",
    )
