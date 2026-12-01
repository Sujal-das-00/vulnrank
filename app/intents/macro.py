"""MACRO_ECONOMIC_INDICATOR_GENERAL: a published annual macroeconomic statistic for a country (World Bank World Development Indicators).

The value is the World Bank's own annual figure for the requested year, or its most recent published year when none is named. It is annual and
lags the present by months: it is NOT a monthly print and NOT a central-bank policy rate, and the answer says so. A policy-rate or other
indicator the World Bank does not publish is reported as unsupported, never answered with a different statistic.
"""
from __future__ import annotations

import re
from typing import Any

from app.intents.common import first, free_text, ok, soft
from app.sources.base import Fetcher, SourceError

WB = "https://api.worldbank.org/v2/country/{c}/indicator/{i}"

# (regex on the lower-cased request, World Bank code, label). The first match wins, so the more specific patterns come first.
INDICATORS: list[tuple[str, str, str]] = [
    (r"real\s+interest|real\s+rate", "FR.INR.RINR", "Real interest rate (%)"),
    (r"lending\s+(?:interest\s+)?rate|prime\s+rate", "FR.INR.LEND", "Lending interest rate (%)"),
    (r"deposit\s+(?:interest\s+)?rate", "FR.INR.DPST", "Deposit interest rate (%)"),
    (r"gdp\s+per\s+capita\s+growth", "NY.GDP.PCAP.KD.ZG", "GDP per capita growth (annual %)"),
    (r"youth\s+unemploy", "SL.UEM.1524.ZS", "Youth unemployment (% of labour force aged 15-24, modelled ILO estimate)"),
    (r"unemploy|jobless", "SL.UEM.TOTL.ZS", "Unemployment, total (% of labour force, modelled ILO estimate)"),
    (r"gdp\s+deflator", "NY.GDP.DEFL.KD.ZG", "Inflation, GDP deflator (annual %)"),
    (r"population\s+growth", "SP.POP.GROW", "Population growth (annual %)"),
    (r"trade\b.*gdp|trade\s+openness", "NE.TRD.GNFS.ZS", "Trade (% of GDP)"),
    (r"government\s+debt|public\s+debt|debt.*gdp", "GC.DOD.TOTL.GD.ZS", "Central government debt, total (% of GDP)"),
    (r"current\s+account", "BN.CAB.XOKA.GD.ZS", "Current account balance (% of GDP)"),
    (r"labou?r\s+force\s+participation", "SL.TLF.CACT.ZS", "Labour force participation rate (% of population 15+)"),
    # the broad patterns come last: "growth rate" and "gdp" also occur inside the more specific names above
    (r"inflation|\bcpi\b|consumer\s+price", "FP.CPI.TOTL.ZG", "Inflation, consumer prices (annual %)"),
    (r"gdp|economic\s+growth|growth\s+rate", "NY.GDP.MKTP.KD.ZG", "GDP growth (annual %)"),
]
UNSUPPORTED = re.compile(r"policy\s+rate|federal\s+funds|fed\s+funds|repo\s+rate|refinancing|bank\s+rate|base\s+rate|discount\s+rate|key\s+rate|"
                         r"\bfomc\b|\becb\s+rate|interest\s+rate\s+decision", re.I)

COUNTRIES = {
    "united states": "US", "usa": "US", "u.s.": "US", "america": "US", "us": "US", "united kingdom": "GB", "uk": "GB", "britain": "GB", "england": "GB",
    "euro area": "XC", "eurozone": "XC", "euro zone": "XC", "germany": "DE", "france": "FR", "italy": "IT", "spain": "ES", "netherlands": "NL",
    "japan": "JP", "china": "CN", "india": "IN", "brazil": "BR", "canada": "CA", "australia": "AU", "mexico": "MX", "russia": "RU",
    "south korea": "KR", "korea": "KR", "indonesia": "ID", "turkey": "TR", "turkiye": "TR", "saudi arabia": "SA", "switzerland": "CH",
    "sweden": "SE", "norway": "NO", "denmark": "DK", "poland": "PL", "argentina": "AR", "south africa": "ZA", "nigeria": "NG", "egypt": "EG",
    "pakistan": "PK", "bangladesh": "BD", "vietnam": "VN", "thailand": "TH", "malaysia": "MY", "singapore": "SG", "philippines": "PH",
    "new zealand": "NZ", "ireland": "IE", "portugal": "PT", "greece": "GR", "israel": "IL", "united arab emirates": "AE", "uae": "AE",
    "chile": "CL", "colombia": "CO", "peru": "PE", "kenya": "KE", "ukraine": "UA", "world": "WLD", "global": "WLD",
}
_ISO2 = re.compile(r"^[A-Za-z]{2}$")
_ISO3 = re.compile(r"^[A-Za-z]{3}$")
_YEAR = re.compile(r"\b(19[6-9]\d|20[0-4]\d)\b")


def parse_indicator(params: dict[str, Any]) -> tuple[str, str] | None:
    text = " ".join(x.lower() for x in (first(params, "indicator", "metric", "statistic"), free_text(params)) if x)
    for rx, code, label in INDICATORS:
        if re.search(rx, text):
            return code, label
    return None


def parse_country(params: dict[str, Any]) -> str | None:
    raw = first(params, "country", "region", "geography", "iso", "country_code")
    if raw:
        r = raw.strip()
        low = r.lower()
        if low in COUNTRIES:  # aliases first: "uk" and "uae" are not ISO codes
            return COUNTRIES[low]
        if _ISO2.match(r) or _ISO3.match(r):
            return r.upper()
    text = " ".join(x.lower() for x in (first(params, "indicator"), free_text(params), raw) if x)
    for name in sorted(COUNTRIES, key=len, reverse=True):
        if re.search(rf"(?<![a-z]){re.escape(name)}(?![a-z])", text):
            return COUNTRIES[name]
    return None


def parse_year(params: dict[str, Any]) -> int | None:
    raw = first(params, "year", "date", "period")
    m = _YEAR.search(raw or "") or _YEAR.search(free_text(params) or "") or _YEAR.search(first(params, "indicator") or "")
    return int(m.group(1)) if m else None


async def indicator(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    blank = {"rate_pct": None}
    text = " ".join(x for x in (first(params, "indicator"), free_text(params)) if x)
    ind = parse_indicator(params)
    if ind is None:
        if UNSUPPORTED.search(text):
            return soft("unsupported_indicator", "Central-bank policy rates (federal funds, repo, refinancing rates) are not published by the World Bank, which is this "
                        "service's source, so no value is given rather than a different statistic. Supported: inflation (CPI), unemployment, GDP growth, "
                        "lending, deposit and real interest rates, debt, current account.", **blank)
        return soft("unsupported_indicator", "The statistic was not recognised. Supported: inflation (CPI), unemployment, GDP growth, lending, deposit and real "
                    "interest rates, population growth, trade, government debt, current account, labour force participation.", **blank)
    code, label = ind
    country = parse_country(params)
    if not country:
        return soft("no_country", "No country was found in the request, so no value is given. Supply country (for example US or India).", **blank, indicator=label)
    year = parse_year(params)
    query: dict[str, Any] = {"format": "json", "per_page": 5}
    query.update({"date": year} if year else {"mrnev": 1})
    try:
        _, js = await f.get_json(WB.format(c=country, i=code), query, timeout=timeout, deadline=deadline)
    except SourceError as e:
        return soft("unavailable", f"The World Bank API was unavailable ({e.kind}), so no value is given rather than a guess.", **blank, indicator=label, country=country)
    rows = js[1] if isinstance(js, list) and len(js) > 1 and isinstance(js[1], list) else None
    if rows is None:
        msg = "; ".join(str(m.get("value")) for m in (js[0].get("message") or [])) if isinstance(js, list) and js and isinstance(js[0], dict) and js[0].get("message") else "no data"
        return soft("not_found", f"The World Bank has no {label} series for '{country}' ({msg}), so no value is given.", **blank, indicator=label, country=country)
    row = next((r for r in rows if isinstance(r, dict) and r.get("value") is not None), None)
    if row is None:
        when = f"for {year}" if year else "for any recent year"
        return soft("no_data", f"The World Bank publishes no {label} value for {(rows[0]['country']['value'] if rows else country)} {when} (annual data lags; "
                    "the latest year may not be released yet).", **blank, indicator=label, country=country, year=year)
    value = round(float(row["value"]), 4)
    name = row["country"]["value"]
    answer = (f"{label} for {name} in {row['date']} was {value:.2f} (World Bank World Development Indicators). This is an annual figure published with a "
              "lag, not a monthly print or a central-bank policy rate.")
    return ok(answer, 0.9, rate_pct=value, indicator=label, indicator_code=code, country=name, country_code=row.get("countryiso3code") or country, year=int(row["date"]),
              source="World Bank WDI", unit="percent" if "%" in label else "")
