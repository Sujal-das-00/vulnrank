"""WEATHER_FORECAST_GENERAL: the forecast for a place over the next N hours (Open-Meteo, keyless, worldwide).

Reports the high and low air temperature, the highest hourly chance of precipitation and the most significant weather condition over the
window, from Open-Meteo's hourly forecast. The place resolution is shared with WEATHER_CHECK_TEMPERATURE.
"""
from __future__ import annotations

import re
from typing import Any

from app.intents.common import first, free_text, ok, soft
from app.intents.weather import FORECAST, _geocode, parse_location
from app.sources.base import Fetcher, SourceError

MAX_HOURS = 168
# WMO weather interpretation codes -> (description, severity). The window's condition is the highest-severity hour.
WMO = {0: "clear sky", 1: "mainly clear", 2: "partly cloudy", 3: "overcast", 45: "fog", 48: "freezing fog", 51: "light drizzle", 53: "drizzle",
       55: "heavy drizzle", 56: "freezing drizzle", 57: "heavy freezing drizzle", 61: "light rain", 63: "rain", 65: "heavy rain", 66: "freezing rain",
       67: "heavy freezing rain", 71: "light snow", 73: "snow", 75: "heavy snow", 77: "snow grains", 80: "light rain showers", 81: "rain showers",
       82: "violent rain showers", 85: "snow showers", 86: "heavy snow showers", 95: "thunderstorm", 96: "thunderstorm with hail", 99: "severe thunderstorm with hail"}
_HOURS = re.compile(r"(\d{1,3})\s*[- ]?\s*(?:hours?|hrs?|h)\b", re.I)
_DAYS = re.compile(r"(\d{1,2})\s*[- ]?\s*days?\b", re.I)
# a time-window phrase must not reach the geocoder as part of the place name ("Lisbon over the next 3 days")
_WINDOW_PHRASE = re.compile(r"\s*\b(?:over|for|during|within|in|across)?\s*(?:the\s+)?(?:next|coming|following|upcoming)\s+(?:\d+\s*[- ]?\s*)?(?:hours?|hrs?|days?|weeks?)\b"
                            r"|\s*\b(?:tomorrow|tonight|this\s+week|this\s+weekend|this\s+afternoon|this\s+evening)\b", re.I)


def parse_window(params: dict[str, Any]) -> int:
    raw = first(params, "window_hours", "hours", "window")
    text = " ".join(x for x in (raw, free_text(params)) if x)
    if raw and raw.strip().isdigit():
        return max(1, min(int(raw), MAX_HOURS))
    if m := _HOURS.search(text):
        return max(1, min(int(m.group(1)), MAX_HOURS))
    if m := _DAYS.search(text):
        return max(1, min(int(m.group(1)) * 24, MAX_HOURS))
    if re.search(r"\b(week|7 days)\b", text, re.I):
        return MAX_HOURS
    if re.search(r"\b(tomorrow|48)\b", text, re.I):
        return 48
    return 24


_PREP = re.compile(r"\b(?:in|at|for|near|of|around)\s+", re.I)
_QUESTION_KEYS = ("question", "query", "q", "text", "input", "prompt")


def _last_place(text: str) -> str:
    """The place in a question is the phrase after its LAST preposition: "a hurricane warning in effect for Miami, Florida" -> "Miami, Florida"."""
    ms = list(_PREP.finditer(text))
    return ("in " + text[ms[-1].end():]) if ms else text


def clean_params(params: dict[str, Any]) -> dict[str, Any]:
    out = {k: _WINDOW_PHRASE.sub("", v) if k in (*_QUESTION_KEYS, "location", "city", "place") and isinstance(v, str) else v for k, v in params.items()}
    if not any(out.get(k) for k in ("location", "city", "place", "latitude", "lat")):
        for k in _QUESTION_KEYS:
            if isinstance(out.get(k), str):
                out[k] = _last_place(out[k])
    return out


async def resolve_place(f: Fetcher, params: dict[str, Any], timeout: float, deadline: float | None, what: str, blank: dict[str, Any]):
    """-> (lat, lon, place, None) or (None, None, None, soft_answer)."""
    kind, lat, lon = parse_location(clean_params(params))
    if kind == "none":
        return None, None, None, soft("no_location", f"No location was found in the request, so no {what} is given. Supply location (a city such as London, or latitude,longitude).", **blank)
    place = None
    if kind.startswith("place:"):
        text = kind[6:]
        try:
            rows = await _geocode(f, text, timeout, deadline)
        except SourceError as e:
            return None, None, None, soft("unavailable", f"The geocoder was unavailable ({e.kind}), so '{text}' could not be located and no {what} is given.", **blank)
        if not rows:
            return None, None, None, soft("location_not_resolved", f"'{text}' did not match a known place, so no {what} is given. Add a country or state, e.g. 'Springfield, Illinois'.", **blank)
        top = rows[0]
        lat, lon = top["latitude"], top["longitude"]
        place = ", ".join(str(x) for x in (top.get("name"), top.get("admin1"), top.get("country")) if x)
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None, None, None, soft("invalid_coordinates", f"Coordinates are out of range, so no {what} is given.", **blank)
    return lat, lon, place, None


async def forecast(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    blank = {"temp_max_c": None, "temp_min_c": None, "precipitation_probability_pct": None, "condition": None}
    hours = parse_window(params)
    lat, lon, place, err = await resolve_place(f, params, timeout, deadline, "forecast", blank)
    if err:
        return err
    try:
        _, js = await f.get_json(FORECAST, {"latitude": lat, "longitude": lon, "hourly": "temperature_2m,precipitation_probability,precipitation,weather_code",
                                            "forecast_hours": hours, "timezone": "GMT"}, timeout=timeout, deadline=deadline)
        h = js["hourly"]
        times, temps, probs, rain, codes = h["time"], h["temperature_2m"], h["precipitation_probability"], h["precipitation"], h["weather_code"]
    except SourceError as e:
        return soft("unavailable", f"The forecast source was unavailable ({e.kind}), so no forecast is given rather than a guess.", **blank, location=place)
    except (KeyError, TypeError):
        return soft("unavailable", "The forecast source returned no hourly data.", **blank, location=place)
    tvals = [t for t in temps if t is not None]
    if not tvals:
        return soft("unavailable", "The forecast source returned no temperatures for this window.", **blank, location=place)
    pvals = [p for p in probs if p is not None]
    total_rain = round(sum(r for r in rain if r is not None), 1)
    code = max((c for c in codes if c is not None), default=None)
    cond = WMO.get(code, "unspecified") if code is not None else "unspecified"
    where = place or f"{lat:.2f}, {lon:.2f}"
    tmax, tmin = round(max(tvals), 1), round(min(tvals), 1)
    pmax = max(pvals) if pvals else None
    when = f"next {hours} hours from {times[0]}Z"
    answer = (f"Forecast for {where} over the {when}: high {tmax} °C, low {tmin} °C, most significant condition {cond}, up to {pmax}% chance of precipitation "
              f"({total_rain} mm expected in total) (Open-Meteo).") if pmax is not None else \
             f"Forecast for {where} over the {when}: high {tmax} °C, low {tmin} °C, most significant condition {cond}, {total_rain} mm precipitation expected (Open-Meteo)."
    return ok(answer, 0.9, location=where, place=place, when=when, window_hours=hours, temp_max_c=tmax, temp_min_c=tmin, precipitation_probability_pct=pmax,
              precipitation_mm=total_rain, condition=cond, weather_code=code, latitude=lat, longitude=lon, source="Open-Meteo", issued_at=times[0] + "Z")
