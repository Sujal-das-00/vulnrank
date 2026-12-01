"""FINANCIAL_DATA_GENERAL: market capitalisation and trading volume for a crypto asset (coinpaprika) or a US-listed equity (Nasdaq).

Crypto: market cap, 24h volume, price, rank and recent price changes. Equities: market cap, price, sector, 52-week range and dividend, from the
Nasdaq summary. An asset neither source knows is "not found"; company fundamentals such as P/E or revenue growth are not published by either
source, and the answer says so instead of estimating them.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

from app.intents.common import first, free_text, ok, soft
from app.intents.stocks import NASDAQ_INFO, _money, parse_ticker
from app.sources.base import Fetcher, SourceError

CP_SEARCH = "https://api.coinpaprika.com/v1/search/"
CP_TICKER = "https://api.coinpaprika.com/v1/tickers/{id}"
NASDAQ_SUMMARY = "https://api.nasdaq.com/api/quote/{t}/summary"
EQUITY_HINT = re.compile(r"\b(stock|stocks|share|shares|equity|p/?e\b|price[- ]to[- ]earnings|earnings|eps|revenue|dividend|nasdaq|nyse|sector|10-k)\b", re.I)
FUNDAMENTALS = re.compile(r"\b(p/?e|price[- ]to[- ]earnings|eps|revenue|earnings|profit|margin|ebitda|debt|cash flow)\b", re.I)
CRYPTO_STOP = frozenset("""WHAT IS THE OF FOR AND MARKET CAP CAPITALIZATION CAPITALISATION VOLUME TRADING TRADED HOUR HOURS ON IN USD DOLLARS GIVE ME SHOW
TOKEN COIN CRYPTO CRYPTOCURRENCY DATA FINANCIAL STATS STATISTICS ITS HAS HOW MUCH AND BASE ETHEREUM CHAIN 24H""".split())


def _crypto_terms(params: dict[str, Any]) -> list[str]:
    explicit = first(params, "asset", "token", "symbol", "coin", "name")
    out: list[str] = []
    if explicit and len(explicit) <= 64:
        out.append(explicit.strip())
    text = free_text(params)
    if text:
        for m in re.finditer(r"\b[A-Za-z][A-Za-z0-9]{1,14}\b", text):
            w = m.group(0)
            if w.upper() not in CRYPTO_STOP and w not in out and (w.isupper() or w[0].isupper()):
                out.append(w)
    return out[:4]


MAX_RANK_WHEN_TICKER_LIKE = 1000  # real coins; coinpaprika also lists rank-3000+ "tokenised stock" tokens named AAPL, TSLA ...


async def _crypto(f: Fetcher, terms: list[str], timeout: float, deadline: float | None, max_rank: int | None = None):
    """-> (record, status). A search hit must match the term by symbol or name exactly; the best-ranked such coin wins."""
    status = "not_found"
    for term in terms:
        try:
            _, js = await f.get_json(CP_SEARCH, {"q": term, "c": "currencies", "limit": 8}, timeout=timeout, deadline=deadline)
        except SourceError as e:
            status = e.kind
            continue
        cands = [c for c in (js or {}).get("currencies", []) if c.get("is_active") and (c.get("symbol", "").lower() == term.lower() or c.get("name", "").lower() == term.lower())
                 and (max_rank is None or 0 < (c.get("rank") or 0) <= max_rank)]
        if not cands:
            continue
        best = min(cands, key=lambda c: c.get("rank") or 10**9)
        try:
            _, tk = await f.get_json(CP_TICKER.format(id=best["id"]), timeout=timeout, deadline=deadline)
        except SourceError as e:
            return None, e.kind
        if isinstance(tk, dict) and (tk.get("quotes") or {}).get("USD"):
            return tk, "available"
    return None, status


async def _equity(f: Fetcher, t: str, timeout: float, deadline: float | None):
    got: dict[str, Any] = {}
    for cls in ("stocks", "etf"):
        try:
            (_, info), (_, summ) = await asyncio.gather(
                f.get_json(NASDAQ_INFO.format(t=t), {"assetclass": cls}, timeout=timeout, deadline=deadline, soft_statuses=frozenset({400})),
                f.get_json(NASDAQ_SUMMARY.format(t=t), {"assetclass": cls}, timeout=timeout, deadline=deadline, soft_statuses=frozenset({400})))
        except SourceError as e:
            return None, e.kind
        if (info or {}).get("data") and (summ or {}).get("data"):
            got = {"info": info["data"], "summary": summ["data"].get("summaryData") or {}}
            break
    return (got or None), ("available" if got else "not_found")


def _num(v: Any) -> float | None:
    return _money(v)


async def lookup(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    blank = {"market_cap_usd": None, "volume_24h_usd": None, "metrics": None}
    text = " ".join(x for x in (first(params, "asset"), free_text(params)) if x)
    if not text:
        return soft("no_asset", "No asset was found in the request, so no data is given. Supply asset (a token name or symbol, or a US stock ticker).", **blank, asset=None)
    equity_first = bool(EQUITY_HINT.search(text))
    ticker = parse_ticker(params)
    terms = _crypto_terms(params)
    rec, status, kind = None, "not_found", None
    order = ["equity", "crypto"] if equity_first and ticker else ["crypto", "equity"]
    for step in order:
        if step == "crypto" and terms:
            rec, status = await _crypto(f, terms, timeout, deadline, MAX_RANK_WHEN_TICKER_LIKE if ticker else None)
            kind = "crypto" if rec else None
        elif step == "equity" and ticker:
            rec, status = await _equity(f, ticker, timeout, deadline)
            kind = "equity" if rec else None
        if rec:
            break
    asked_fundamentals = bool(FUNDAMENTALS.search(text))
    if not rec:
        code = "unavailable" if status not in ("not_found",) else "not_found"
        msg = ("The data sources were unavailable, so no figures are given rather than a guess." if code == "unavailable"
               else "No crypto asset or US-listed equity matched the request exactly, so no figures are given.")
        return soft(code, msg, **blank, asset=ticker or (terms[0] if terms else None))
    if kind == "crypto":
        q = rec["quotes"]["USD"]
        cap, vol, price = q.get("market_cap"), q.get("volume_24h"), q.get("price")
        metrics = {"price_usd": price, "rank": rec.get("rank"), "market_cap_usd": cap, "volume_24h_usd": vol, "percent_change_24h": q.get("percent_change_24h"),
                   "percent_change_7d": q.get("percent_change_7d"), "percent_change_30d": q.get("percent_change_30d"), "ath_price_usd": q.get("ath_price"),
                   "total_supply": rec.get("total_supply"), "max_supply": rec.get("max_supply")}
        label = f"{rec['name']} ({rec['symbol']})"
        answer = (f"{label}: market cap ${cap:,.0f} USD, 24-hour trading volume ${vol:,.0f} USD, price ${price:,.4f} USD, market-cap rank #{rec.get('rank')} "
                  f"(coinpaprika, updated {rec.get('last_updated')}).")
        return ok(answer, 0.9, asset=label, asset_type="crypto", market_cap_usd=round(cap) if cap is not None else None, volume_24h_usd=round(vol) if vol is not None else None,
                  metrics=metrics, source="coinpaprika")
    info, summ = rec["info"], rec["summary"]
    price = _num((info.get("primaryData") or {}).get("lastSalePrice"))
    cap = _num((summ.get("MarketCap") or {}).get("value"))
    shares_vol = _num((summ.get("ShareVolume") or {}).get("value"))
    metrics = {"price_usd": price, "market_cap_usd": cap, "share_volume": shares_vol, "sector": (summ.get("Sector") or {}).get("value"),
               "industry": (summ.get("Industry") or {}).get("value"), "fifty_two_week_high_low": (summ.get("FiftTwoWeekHighLow") or {}).get("value"),
               "annualized_dividend": (summ.get("AnnualizedDividend") or {}).get("value"), "dividend_yield": (summ.get("Yield") or {}).get("value"),
               "as_of": (info.get("primaryData") or {}).get("lastTradeTimestamp")}
    label = f"{info.get('companyName') or ticker} ({ticker})"
    answer = f"{label}: market cap {'$' + format(cap, ',.0f') + ' USD' if cap else 'not published'}, last price {'$' + format(price, ',.2f') if price else 'n/a'} USD (Nasdaq)."
    if shares_vol:
        answer += f" Share volume {shares_vol:,.0f}; a US-dollar 24-hour volume is not published."
    if asked_fundamentals:
        answer += " Fundamentals such as P/E, EPS and revenue growth are not published by this service's sources, so none is given."
    return ok(answer, 0.85, asset=label, asset_type="equity", market_cap_usd=round(cap) if cap else None, volume_24h_usd=None, metrics=metrics, source="Nasdaq")
