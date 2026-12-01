"""STORM_ALERT_GENERAL: severe-weather risk for a place over the next N hours.

A deterministic rule on Open-Meteo's hourly forecast (peak wind gust, hourly and total precipitation, thunderstorm / heavy snow / freezing rain
codes), plus the official active alerts from the US National Weather Service when the place is in the United States. The score is a documented
rule, not an official warning level: when no official alert source covers a place the answer says so instead of implying "no warning".
"""
from __future__ import annotations

import asyncio
from typing import Any

from app.intents.common import ok, soft
from app.intents.forecast import FORECAST, WMO, parse_window, resolve_place
from app.sources.base import Fetcher, SourceError

NWS = "https://api.weather.gov/alerts/active"
NWS_FLOOR = {"Extreme": 90, "Severe": 70, "Moderate": 45, "Minor": 25}
GUST_STEPS = [(118, 100), (89, 85), (62, 65), (50, 40), (40, 20)]  # km/h: hurricane force, storm, gale, strong, fresh
LEVELS = [(70, "severe"), (45, "high"), (20, "moderate"), (0, "low")]


def score(peak_gust: float, peak_hourly_mm: float, total_mm: float, codes: set[int]) -> tuple[int, list[str]]:
    why: list[str] = []
    pts = next((p for g, p in GUST_STEPS if peak_gust >= g), 0)
    if pts:
        why.append(f"peak gust {peak_gust:.0f} km/h")
    for mm, add in ((20, 30), (10, 20), (4, 10)):
        if peak_hourly_mm >= mm:
            pts += add
            why.append(f"{peak_hourly_mm:.1f} mm in one hour")
            break
    if codes & {95, 96, 99}:
        pts += 20
        why.append("thunderstorm forecast")
    if codes & {75, 86, 66, 67}:
        pts += 15
        why.append("heavy snow or freezing rain forecast")
    if total_mm >= 50:
        pts += 10
        why.append(f"{total_mm:.0f} mm total")
    return min(pts, 100), why


def level(s: int) -> str:
    return next(name for floor, name in LEVELS if s >= floor)


async def _nws(f: Fetcher, lat: float, lon: float, timeout: float, deadline: float | None):
    """-> (alerts | None, status). None means the NWS does not cover this point (outside the US) or was unreachable."""
    try:
        status, js = await f.get_json(NWS, {"point": f"{lat:.4f},{lon:.4f}"}, timeout=timeout, deadline=deadline, soft_statuses=frozenset({400}))
    except SourceError as e:
        return None, e.kind
    if js is None:
        return None, "not_covered"
    out = []
    for ft in (js.get("features") or [])[:10]:
        p = ft.get("properties") or {}
        out.append({"event": p.get("event"), "severity": p.get("severity"), "headline": p.get("headline"), "expires": p.get("expires")})
    return out, "available"


async def storm_alert(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    blank = {"risk_score": None, "risk_level": None, "peak_gust_kmh": None, "precipitation_mm": None}
    hours = parse_window(params)
    lat, lon, place, err = await resolve_place(f, params, timeout, deadline, "storm risk", blank)
    if err:
        return {**err, "location": None, "window": None}

    async def om():
        _, js = await f.get_json(FORECAST, {"latitude": lat, "longitude": lon, "hourly": "wind_gusts_10m,precipitation,weather_code", "forecast_hours": hours,
                                            "timezone": "GMT", "wind_speed_unit": "kmh"}, timeout=timeout, deadline=deadline)
        return js["hourly"]
    try:
        h, (alerts, nws_status) = await asyncio.gather(om(), _nws(f, lat, lon, timeout, deadline))
        times, gusts, rain, codes = h["time"], h["wind_gusts_10m"], h["precipitation"], h["weather_code"]
    except SourceError as e:
        return soft("unavailable", f"The weather source was unavailable ({e.kind}), so no storm risk is given rather than a guess.", **blank, location=place, window=None)
    except (KeyError, TypeError):
        return soft("unavailable", "The weather source returned no hourly data.", **blank, location=place, window=None)
    g = [x for x in gusts if x is not None]
    r = [x for x in rain if x is not None]
    if not g:
        return soft("unavailable", "The weather source returned no wind data for this window.", **blank, location=place, window=None)
    peak, peak_h, total = max(g), (max(r) if r else 0.0), sum(r)
    s, why = score(peak, peak_h, total, {c for c in codes if c is not None})
    for a in alerts or []:
        floor = NWS_FLOOR.get(a.get("severity") or "", 0)
        if floor > s:
            s = floor
        why.append(f"NWS {a['event']}")
    where = place or f"{lat:.2f}, {lon:.2f}"
    window = f"next {hours} hours from {times[0]}Z"
    lvl = level(s)
    coverage = ("official US National Weather Service alerts checked: " + (f"{len(alerts)} active" if alerts else "none active")) if nws_status == "available" else \
               "official alerts are only checked for US locations, so this is a forecast-based estimate"
    answer = (f"Storm risk for {where} over the {window}: {lvl} (score {s}/100; peak gust {peak:.0f} km/h, up to {peak_h:.1f} mm/hour, {total:.1f} mm in total"
              f"{'; ' + ', '.join(why) if why else ''}). {coverage[0].upper() + coverage[1:]}.")
    return ok(answer, 0.85 if nws_status == "available" else 0.75, location=where, risk_score=s, risk_level=lvl, peak_gust_kmh=round(peak, 1), precipitation_mm=round(total, 1),
              window=window, peak_hourly_precipitation_mm=round(peak_h, 1), drivers=why, active_alerts=alerts, official_alerts_checked=nws_status == "available",
              most_significant_condition=WMO.get(max((c for c in codes if c is not None), default=0), "unspecified"), source="Open-Meteo" + (" + US NWS" if alerts is not None else ""))
