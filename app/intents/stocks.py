"""STOCK_PRICE_US_EQUITY: the current (last regular-session) share price of a US-listed equity or ETF, in US dollars.

Two independent public quote services (Nasdaq and CNBC) are read and compared. A quote service that fails is reported, never read as a price
of zero; a ticker neither service knows is "not found", never an invented price.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

from app.intents.common import first, free_text, ok, soft
from app.sources.base import Fetcher, SourceError

NASDAQ_INFO = "https://api.nasdaq.com/api/quote/{t}/info"
CNBC = "https://quote.cnbc.com/quote-html-webservice/restQuote/symbolType/symbol"
CNBC_PARAMS = {"requestMethod": "itv", "noform": "1", "partnerId": "2", "fund": "1", "exthrs": "1", "output": "json", "events": "1"}
MAX_DISAGREE_PCT = 2.0
SOFT = frozenset({400})

# Company name -> ticker for the names people actually ask about. Anything not here must be given as a ticker.
COMPANIES = {
    "apple": "AAPL", "microsoft": "MSFT", "alphabet": "GOOGL", "google": "GOOGL", "amazon": "AMZN", "meta": "META", "facebook": "META",
    "tesla": "TSLA", "nvidia": "NVDA", "netflix": "NFLX", "intel": "INTC", "amd": "AMD", "advanced micro devices": "AMD", "oracle": "ORCL",
    "salesforce": "CRM", "adobe": "ADBE", "cisco": "CSCO", "ibm": "IBM", "qualcomm": "QCOM", "broadcom": "AVGO", "paypal": "PYPL",
    "visa": "V", "mastercard": "MA", "jpmorgan": "JPM", "jp morgan": "JPM", "bank of america": "BAC", "goldman sachs": "GS", "wells fargo": "WFC",
    "berkshire hathaway": "BRK.B", "walmart": "WMT", "costco": "COST", "target": "TGT", "home depot": "HD", "nike": "NKE", "starbucks": "SBUX",
    "mcdonald's": "MCD", "mcdonalds": "MCD", "coca-cola": "KO", "coca cola": "KO", "pepsico": "PEP", "pepsi": "PEP", "disney": "DIS",
    "boeing": "BA", "exxon": "XOM", "exxonmobil": "XOM", "chevron": "CVX", "pfizer": "PFE", "johnson & johnson": "JNJ", "unitedhealth": "UNH",
    "eli lilly": "LLY", "uber": "UBER", "airbnb": "ABNB", "shopify": "SHOP", "palantir": "PLTR", "coinbase": "COIN", "robinhood": "HOOD",
    "snowflake": "SNOW", "spotify": "SPOT", "zoom": "ZM", "ford": "F", "general motors": "GM", "at&t": "T", "verizon": "VZ",
    "s&p 500 etf": "SPY", "spdr s&p 500": "SPY", "qqq": "QQQ", "invesco qqq": "QQQ",
}
# Words that look like tickers in an upper-case question but are not.
STOP = frozenset("""A I AM AN AND ARE AS AT BE BY CEO CFO CPI DO ETF FOR FROM GDP HAS HOW IF IN IS IT ITS ME MY NOT NOW OF ON OR PE PRICE
SHARE SO THE TO UK US USA USD USDT WAS WHAT WHEN WHO WHY WILL WITH YOU EUR GBP NYSE NASDAQ AI API IPO EPS TTM YTD""".split())
_TICKER = re.compile(r"^[A-Z]{1,5}(?:[.\-][A-Z])?$")
_DOLLAR = re.compile(r"\$([A-Za-z]{1,5}(?:[.\-][A-Za-z])?)\b")
_PAREN = re.compile(r"\(\s*([A-Za-z]{1,5}(?:[.\-][A-Za-z])?)\s*\)")
_CAPS = re.compile(r"\b([A-Z]{1,5}(?:\.[A-Z])?)\b")


def parse_ticker(params: dict[str, Any]) -> str | None:
    """A US ticker from `ticker`/`symbol`, or from a question: $AAPL, (AAPL), a known company name, or an upper-case token."""
    explicit = first(params, "ticker", "symbol", "stock", "equity", "asset", "company", "name")
    for text in (explicit, free_text(params)):
        if not text:
            continue
        t = text.strip()
        low = t.lower()
        if text is explicit and low in COMPANIES:  # "Apple", "Intel", "Visa" fit the ticker pattern but are names
            return COMPANIES[low]
        if _TICKER.fullmatch(t.upper()) and (t.isupper() or text is explicit) and t.upper() not in STOP:
            return t.upper().replace("-", ".")
        for pat in (_DOLLAR, _PAREN):
            m = pat.search(t)
            if m and m.group(1).upper() not in STOP:
                return m.group(1).upper().replace("-", ".")
        for name in sorted(COMPANIES, key=len, reverse=True):
            if re.search(rf"(?<![a-z]){re.escape(name)}(?![a-z])", low):
                return COMPANIES[name]
        for m in _CAPS.finditer(t):
            if m.group(1) not in STOP and len(m.group(1)) >= 2:
                return m.group(1)
    return None


def _money(s: Any) -> float | None:
    try:
        v = float(re.sub(r"[^0-9.\-]", "", str(s)))
        return v if v > 0 else None
    except ValueError:
        return None


async def _nasdaq(f: Fetcher, t: str, timeout: float, deadline: float | None):
    """-> (price, status, as_of, name). Stocks first, then ETFs."""
    for cls in ("stocks", "etf"):
        try:
            _, js = await f.get_json(NASDAQ_INFO.format(t=t), {"assetclass": cls}, timeout=timeout, deadline=deadline, soft_statuses=SOFT)
        except SourceError as e:
            return None, e.kind, None, None
        data = (js or {}).get("data") if isinstance(js, dict) else None
        if not data:
            continue
        p = data.get("primaryData") or {}
        price = _money(p.get("lastSalePrice"))
        if price is None:
            return None, "malformed", None, None
        return price, "available", p.get("lastTradeTimestamp"), data.get("companyName")
    return None, "not_found", None, None


async def _cnbc(f: Fetcher, t: str, timeout: float, deadline: float | None):
    try:
        _, js = await f.get_json(CNBC, {"symbols": t, **CNBC_PARAMS}, timeout=timeout, deadline=deadline)
    except SourceError as e:
        return None, e.kind, None, None
    try:
        q = js["FormattedQuoteResult"]["FormattedQuote"][0]
    except (KeyError, TypeError, IndexError):
        return None, "malformed", None, None
    if q.get("code") != 0:
        return None, "not_found", None, None
    price = _money(q.get("last"))
    if price is None or q.get("currencyCode", "USD") != "USD":
        return None, "malformed", None, None
    return price, "available", q.get("last_time"), q.get("name")


async def stock_price(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    t = parse_ticker(params)
    if not t:
        return soft("no_ticker", "No US stock ticker or known company was found in the request, so no price is given. Supply ticker (for example AAPL).",
                    price_usd=None, ticker=None)
    (np_, ns, nd, nn), (cp, cs, cd, cn) = await asyncio.gather(_nasdaq(f, t, timeout, deadline), _cnbc(f, t, timeout, deadline))
    ev = [{"source": "Nasdaq", "price_usd": np_, "status": ns, "as_of": nd}, {"source": "CNBC", "price_usd": cp, "status": cs, "as_of": cd}]
    if np_ is None and cp is None:
        if ns == "not_found" and cs == "not_found":
            return soft("not_found", f"{t} is not a US-listed ticker either quote service recognises, so no price is given.", price_usd=None, ticker=t, sources=ev)
        return soft("unavailable", f"No quote service returned a price for {t}, so none is given rather than a guess.", price_usd=None, ticker=t, sources=ev)
    price, source, as_of, name, conf, note = (np_, "Nasdaq", nd, nn, 0.9, None) if np_ is not None else (cp, "CNBC", cd, cn, 0.9, None)
    if np_ is not None and cp is not None:
        spread = abs(np_ - cp) / min(np_, cp) * 100
        if spread <= MAX_DISAGREE_PCT:
            conf = 0.97
        else:
            conf, note = 0.6, f"The two quote services differ by {spread:.1f}% (one may be quoting extended hours); the Nasdaq regular-session price is given."
    price = round(price, 4)
    answer = f"{name or t} ({t}) last traded at ${price:,.2f} USD (last regular-session price{', ' + str(as_of) if as_of else ''}; {source}" + \
             (", CNBC agrees" if conf == 0.97 else "") + ")."
    if note:
        answer += " " + note
    return ok(answer, conf, price_usd=price, ticker=t, company=name, currency="USD", price_as_of=as_of, source=source, sources=ev, note=note)
