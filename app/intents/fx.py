"""FX_NOW_CAD / FX_NOW_EUR / FX_NOW_SEK (live mid-market rate) and CURRENCY_EXCHANGE_CONVERT (a stated amount).

Frankfurter (European Central Bank reference rates) is the primary source, as for the top-ranked miners; open.er-api.com corroborates it
and is the fallback; the Bank of Canada is a further fallback for USD/CAD. A source that is down is reported, never read as a rate of zero.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

from app.intents.common import first, free_text, ok, soft
from app.sources.base import Fetcher, SourceError

FRANKFURTER = "https://api.frankfurter.dev/v1/latest"
ER_API = "https://open.er-api.com/v6/latest/{base}"
BOC = "https://www.bankofcanada.ca/valet/observations/FX{base}{quote}/json"
MAX_DISAGREE_PCT = 2.0
SOFT = frozenset({400, 422})

CODES = set("""AUD BGN BRL CAD CHF CNY CZK DKK EUR GBP HKD HUF IDR ILS INR ISK JPY KRW MXN MYR NOK NZD PHP PLN RON SEK SGD THB TRY USD ZAR
AED SAR ARS CLP COP EGP KWD NGN PKR QAR TWD UAH VND""".split())
NAMES = {
    "us dollar": "USD", "u.s. dollar": "USD", "american dollar": "USD", "dollar": "USD", "euro": "EUR", "canadian dollar": "CAD", "loonie": "CAD",
    "swedish krona": "SEK", "swedish kronor": "SEK", "krona": "SEK", "kronor": "SEK", "british pound": "GBP", "pound sterling": "GBP", "pound": "GBP",
    "sterling": "GBP", "yen": "JPY", "japanese yen": "JPY", "swiss franc": "CHF", "franc": "CHF", "australian dollar": "AUD", "indian rupee": "INR",
    "rupee": "INR", "yuan": "CNY", "renminbi": "CNY", "norwegian krone": "NOK", "danish krone": "DKK", "krone": "NOK", "mexican peso": "MXN",
    "new zealand dollar": "NZD", "singapore dollar": "SGD", "south african rand": "ZAR", "rand": "ZAR", "won": "KRW", "euros": "EUR", "dollars": "USD",
}
_AMOUNT = re.compile(r"(?<![A-Za-z0-9.])(\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)(?![A-Za-z0-9])")
_PAIR = re.compile(r"\b([A-Za-z]{3})\s*[/\-]\s*([A-Za-z]{3})\b")


def _codes_in(text: str) -> list[str]:
    """Currency codes in order of appearance: ISO codes in any case, then currency names."""
    low = text.lower()
    hits: list[tuple[int, str]] = []
    for m in re.finditer(r"\b[A-Za-z]{3}\b", text):
        tok = m.group(0)
        if tok.upper() in CODES and (tok.isupper() or tok.upper() != "TRY"):  # "try" is an English word; lower-case codes like "usd" are fine
            hits.append((m.start(), tok.upper()))
    for name in sorted(NAMES, key=len, reverse=True):
        for m in re.finditer(rf"\b{re.escape(name)}\b", low):
            if not any(abs(m.start() - p) < len(name) and c == NAMES[name] for p, c in hits):
                hits.append((m.start(), NAMES[name]))
    out: list[str] = []
    for _, c in sorted(hits):
        if not out or out[-1] != c:
            out.append(c)
    return out


def _clean(code: str | None) -> str | None:
    c = (code or "").strip().upper()
    return c if re.fullmatch(r"[A-Z]{3}", c) else None


def parse_pair(params: dict[str, Any], default_quote: str | None = None) -> tuple[str, str] | None:
    """-> (base, quote): the rate is units of `quote` per one `base`. A bare currency means USD -> that currency."""
    raw = first(params, "currency", "pair", "symbol", "symbols", "to", "quote")
    text = " ".join(x for x in (raw, free_text(params)) if x)
    m = _PAIR.search(text.upper()) if text else None
    if m and m.group(1) in CODES and m.group(2) in CODES and m.group(1) != m.group(2):
        return m.group(1), m.group(2)
    codes = [c for c in _codes_in(text) if c != "USD"] if text else []
    if default_quote and default_quote not in codes:
        codes = codes or [default_quote]
    if not codes:
        return None
    others = codes[0]
    if text and re.search(rf"\b{others}\b\s*(?:to|in|into|vs|per|against)\s*(?:the\s*)?(?:us\s*|u\.s\.\s*)?(?:usd|dollars?)\b", text, re.I):
        return others, "USD"
    return "USD", others


async def _frankfurter(f: Fetcher, base: str, quote: str, timeout: float, deadline: float | None):
    try:
        status, js = await f.get_json(FRANKFURTER, {"base": base, "symbols": quote}, timeout=timeout, deadline=deadline, soft_statuses=SOFT)
    except SourceError as e:
        return None, e.kind, None
    try:
        return float(js["rates"][quote]), "available", js.get("date")
    except (KeyError, TypeError, ValueError):
        return None, "not_found" if status in (404, *SOFT) else "malformed", None


async def _er_api(f: Fetcher, base: str, quote: str, timeout: float, deadline: float | None):
    try:
        status, js = await f.get_json(ER_API.format(base=base), timeout=timeout, deadline=deadline, soft_statuses=SOFT)
    except SourceError as e:
        return None, e.kind, None
    try:
        return float(js["rates"][quote]), "available", str(js.get("time_last_update_utc") or "")[:16] or None
    except (KeyError, TypeError, ValueError):
        return None, "not_found" if status in (404, *SOFT) else "malformed", None


async def _boc(f: Fetcher, base: str, quote: str, timeout: float, deadline: float | None):
    if (base, quote) not in (("USD", "CAD"), ("CAD", "USD")):
        return None, "not_applicable", None
    pair = "USDCAD"
    try:
        _, js = await f.get_json(BOC.format(base="USD", quote="CAD"), {"recent": 1}, timeout=timeout, deadline=deadline)
        obs = js["observations"][-1]
        v = float(obs[f"FX{pair}"]["v"])
        return (v if base == "USD" else 1 / v), "available", obs.get("d")
    except SourceError as e:
        return None, e.kind, None
    except (KeyError, TypeError, ValueError, IndexError):
        return None, "malformed", None


async def rate(f: Fetcher, base: str, quote: str, *, timeout: float, deadline: float | None):
    """-> (rate | None, confidence, source label, date, per-source evidence list)."""
    if base == quote:
        return 1.0, 1.0, "identity", None, []
    (fr, fr_st, fr_d), (er, er_st, er_d), (bo, bo_st, bo_d) = await asyncio.gather(
        _frankfurter(f, base, quote, timeout, deadline), _er_api(f, base, quote, timeout, deadline), _boc(f, base, quote, timeout, deadline))
    ev = [{"source": n, "rate": r, "status": s, "date": d} for n, r, s, d in
          (("Frankfurter (ECB)", fr, fr_st, fr_d), ("open.er-api.com", er, er_st, er_d), ("Bank of Canada", bo, bo_st, bo_d)) if s != "not_applicable"]
    live = [(n, r, d) for n, r, d in (("Frankfurter (ECB reference rates)", fr, fr_d), ("open.er-api.com", er, er_d), ("Bank of Canada", bo, bo_d)) if r and r > 0]
    if not live:
        return None, 0.0, None, None, ev
    name, value, date = live[0]
    conf = 0.9
    if len(live) > 1:
        spread = abs(live[0][1] - live[1][1]) / min(live[0][1], live[1][1]) * 100
        if spread > MAX_DISAGREE_PCT:
            return None, 0.0, "conflicting", None, ev
        conf = 0.97
    return value, conf, name, date, ev


def _unavailable(ev, msg: str, **fields):
    return soft("unavailable" if any(e["status"] not in ("available", "not_found") for e in ev) else "not_found", msg, sources=ev, **fields)


async def fx_now(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None, default_quote: str | None = None) -> dict[str, Any]:
    pair = parse_pair(params, default_quote)
    if not pair:
        return soft("no_currency", "No currency was identified in the request, so no rate is given. Supply currency (for example CAD, EUR, SEK, "
                    "or a pair such as USD/CAD).", rate=None, pair=None)
    base, quote = pair
    value, conf, source, date, ev = await rate(f, base, quote, timeout=timeout, deadline=deadline)
    if value is None:
        if source == "conflicting":
            return soft("conflicting", f"The rate sources disagree by more than {MAX_DISAGREE_PCT:.0f}% for {base}/{quote}, so no single rate is given.",
                        rate=None, pair=f"{base}/{quote}", sources=ev)
        return _unavailable(ev, f"No rate source returned {base}/{quote}, so no rate is given rather than a guess.", rate=None, pair=f"{base}/{quote}")
    value = round(value, 6)
    answer = (f"The current mid-market rate {base}/{quote} is {value} ({quote} per 1 {base}); the inverse {quote}/{base} is {round(1 / value, 6)}. "
              f"Source: {source}{', dated ' + date if date else ''}.")
    return ok(answer, conf, rate=value, pair=f"{base}/{quote}", base=base, quote=quote, inverse_rate=round(1 / value, 6), rate_date=date, source=source, sources=ev)


def fx_now_for(code: str):
    """The handler for FX_NOW_<code>: the target currency is known from the intent, so a bare or empty `currency` still resolves."""
    async def handler(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
        return await fx_now(f, params, timeout=timeout, deadline=deadline, default_quote=code)
    return handler


def parse_convert(params: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    frm, to = _clean(first(params, "from_currency", "from", "base", "source_currency")), _clean(first(params, "to_currency", "to", "target_currency"))
    amt_raw = first(params, "amount", "value", "qty")
    amount: float | None = None
    if amt_raw:
        try:
            amount = float(amt_raw.replace(",", ""))
        except ValueError:
            amount = None
    text = free_text(params)
    if text and (amount is None or not frm or not to):
        codes = _codes_in(text)
        if amount is None:
            m = _AMOUNT.search(text)
            amount = float(m.group(1).replace(",", "")) if m else None
        if not frm and codes:
            frm = codes[0]
        if not to and len(codes) > 1:
            to = next((c for c in codes[1:] if c != frm), None)
    return amount, frm, to


async def convert(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    amount, frm, to = parse_convert(params)
    if amount is None or amount < 0 or not frm or not to:
        return soft("incomplete_request", "A non-negative amount, a source currency and a target currency are all needed to convert. Supply "
                    "amount, from_currency and to_currency (for example 100, USD, EUR).", converted_amount=None, amount=amount, from_currency=frm, to_currency=to)
    value, conf, source, date, ev = await rate(f, frm, to, timeout=timeout, deadline=deadline)
    if value is None:
        if source == "conflicting":
            return soft("conflicting", f"The rate sources disagree by more than {MAX_DISAGREE_PCT:.0f}% for {frm}/{to}, so no conversion is given.",
                        converted_amount=None, from_currency=frm, to_currency=to, sources=ev)
        return _unavailable(ev, f"No rate source returned {frm}/{to}, so no conversion is given rather than a guess.",
                            converted_amount=None, from_currency=frm, to_currency=to)
    out = round(amount * value, 6)
    answer = f"{amount:g} {frm} is {out:,.4f} {to} at {value:.6g} {to} per {frm} ({source}{', dated ' + date if date else ''}), before any fees or spread."
    return ok(answer, conf, converted_amount=out, amount=amount, from_currency=frm, to_currency=to, rate=round(value, 6), rate_date=date,
              source=source, sources=ev)
