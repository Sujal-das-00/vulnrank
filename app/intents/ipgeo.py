"""IP_GEOLOCATION_GENERAL: where a public IP address is located (country, city, coordinates) and which network operates it.

Two public geolocation databases (ipwho.is and ipapi.is) are read and compared. Geolocation is approximate by nature (city level at best), and
that is stated in the answer. Private, loopback and reserved addresses are never sent to a third party: they are answered locally as not locatable.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any

from app.intents.common import first, free_text, ok, soft
from app.sources.base import Fetcher, SourceError

IPWHO = "https://ipwho.is/{ip}"
IPAPI_IS = "https://api.ipapi.is/"
_V4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
_V6 = re.compile(r"(?<![\w:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![\w:])")


def parse_ip(params: dict[str, Any]) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    explicit = first(params, "ip", "ip_address", "address", "host")
    for text in (explicit, free_text(params)):
        if not text:
            continue
        for rx in (_V4, _V6):
            for m in rx.finditer(text):
                try:
                    return ipaddress.ip_address(m.group(1))
                except ValueError:
                    continue
    return None


async def _ipwho(f: Fetcher, ip: str, timeout: float, deadline: float | None):
    try:
        _, js = await f.get_json(IPWHO.format(ip=ip), timeout=timeout, deadline=deadline)
    except SourceError as e:
        return None, e.kind
    if not isinstance(js, dict):
        return None, "malformed"
    if js.get("success") is False:
        return None, "not_found"
    try:
        c = js.get("connection") or {}
        return {"country": js.get("country"), "country_code": js.get("country_code"), "region": js.get("region"), "city": js.get("city"),
                "latitude": float(js["latitude"]), "longitude": float(js["longitude"]), "isp": c.get("isp") or c.get("org"),
                "asn": c.get("asn"), "timezone": (js.get("timezone") or {}).get("id")}, "available"
    except (KeyError, TypeError, ValueError):
        return None, "malformed"


async def _ipapi_is(f: Fetcher, ip: str, timeout: float, deadline: float | None):
    try:
        _, js = await f.get_json(IPAPI_IS, {"q": ip}, timeout=timeout, deadline=deadline)
    except SourceError as e:
        return None, e.kind
    if not isinstance(js, dict) or js.get("is_bogon"):
        return None, "not_found" if isinstance(js, dict) else "malformed"
    try:
        asn = js.get("asn")
        return {"country": js.get("country"), "region": js.get("region"), "city": js.get("city"), "latitude": float(js["lat"]), "longitude": float(js["lon"]),
                "isp": js.get("company"), "asn": asn, "timezone": js.get("timezone")}, "available"
    except (KeyError, TypeError, ValueError):
        return None, "malformed"


async def lookup(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    ip = parse_ip(params)
    if ip is None:
        return soft("no_ip", "No valid IP address was found in the request, so no location is given. Supply ip (for example 8.8.8.8).",
                    ip=None, country=None, city=None, latitude=None, longitude=None, isp=None)
    if not ip.is_global:
        kind = "private" if ip.is_private and not ip.is_loopback else "loopback" if ip.is_loopback else "reserved"
        return soft("not_public", f"{ip} is a {kind} address, not a public internet address, so it has no geographic location (and it was not sent to any service).",
                    ip=str(ip), country=None, city=None, latitude=None, longitude=None, isp=None)
    (a, a_st), (b, b_st) = await asyncio.gather(_ipwho(f, str(ip), timeout, deadline), _ipapi_is(f, str(ip), timeout, deadline))
    ev = [{"source": "ipwho.is", "status": a_st, "country": a and a["country"], "city": a and a["city"]},
          {"source": "ipapi.is", "status": b_st, "country": b and b["country"], "city": b and b["city"]}]
    rec, src = (a, "ipwho.is") if a else (b, "ipapi.is")
    if rec is None:
        code = "not_found" if "not_found" in (a_st, b_st) and not {a_st, b_st} - {"not_found", "malformed"} else "unavailable"
        return soft(code, f"No geolocation source returned a location for {ip}, so none is given rather than a guess.",
                    ip=str(ip), country=None, city=None, latitude=None, longitude=None, isp=None, sources=ev)
    conf, note = 0.85, None
    if a and b:
        if (a["country"] or "").lower() == (b["country"] or "").lower():
            conf = 0.93
        else:
            conf, note = 0.55, f"The two databases place this address in different countries ({a['country']} vs {b['country']}); the first is shown."
    isp = rec["isp"] or (b or {}).get("isp") or (a or {}).get("isp")
    where = ", ".join(str(x) for x in (rec["city"], rec["region"], rec["country"]) if x)
    answer = (f"{ip} is located in {where or 'an unknown place'} (approx. {rec['latitude']:.4f}, {rec['longitude']:.4f}), operated by {isp or 'an unidentified network'}"
              f"{' (AS' + str(rec['asn']).lstrip('AS') + ')' if rec['asn'] else ''}. IP geolocation is approximate, usually accurate to the city at best ({src}).")
    if note:
        answer += " " + note
    return ok(answer, conf, ip=str(ip), country=rec["country"], country_code=rec.get("country_code"), region=rec["region"], city=rec["city"],
              latitude=round(rec["latitude"], 4), longitude=round(rec["longitude"], 4), isp=isp, asn=rec["asn"], timezone=rec["timezone"],
              source=src, sources=ev, note=note)
