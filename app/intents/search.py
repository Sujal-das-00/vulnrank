"""ACADEMIC_SEARCH_GENERAL (Crossref scholarly works) and NEWS_HEADLINES_GENERAL (GDELT news index headlines for a topic).

Both are lists straight from the source: titles, DOIs and links are returned as published, with the source's own total or time window; nothing
is summarised or invented. A topic with no results is "not found".
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from app.intents.common import first, free_text, ok, soft
from app.sources.base import Fetcher, RateLimiter, SourceError

CROSSREF = "https://api.crossref.org/works"
GDELT = "https://api.gdeltproject.org/api/v2/doc/doc"
# GDELT asks for at most one request every 5 seconds per client: one process-wide limiter, and answers are cached for ten minutes
_GDELT_LIMIT = RateLimiter(1, 5.5)
_NEWS_CACHE: dict[tuple[str, str], tuple[float, list[dict[str, Any]]]] = {}
NEWS_TTL = 600.0
MAX_PAPERS, MAX_HEADLINES = 8, 10
_LEAD = re.compile(r"^\s*(?:please\s+)?(?:find|search(?:\s+for)?|show(?:\s+me)?|give(?:\s+me)?|list|get|look\s+up|what\s+(?:are|is))\s+(?:me\s+)?"
                   r"(?:the\s+)?(?:(?:top|latest|recent|current|today'?s|peer[- ]reviewed|scholarly|academic)\s+)*"
                   r"(?:papers?|articles?|studies|research|literature|journals?|publications?|news|headlines?)?\s*(?:on|about|regarding|for|related\s+to|in)?\s*", re.I)
_TAIL = re.compile(r"\s*(?:(?:published\s+in|from)\s+the\s+last\s+\w+\s+years?)?[\s?.!]*$", re.I)
_YEARS = re.compile(r"last\s+(\w+)\s+years?", re.I)
_NUM = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "ten": 10}


def _topic(params: dict[str, Any], *keys: str) -> str | None:
    raw = first(params, *keys) or free_text(params)
    if not raw:
        return None
    t = _TAIL.sub("", _LEAD.sub("", raw)).strip(" \"'")
    return t[:200] or None


async def academic_search(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    blank = {"paper_titles": None, "dois": None, "total_matches": None}
    q = _topic(params, "query", "topic")
    if not q:
        return soft("no_query", "No search topic was found in the request, so no papers are listed. Supply query (for example CRISPR gene editing).", **blank)
    qp: dict[str, Any] = {"query": q, "rows": MAX_PAPERS, "select": "title,DOI,author,issued,container-title,is-referenced-by-count", "sort": "relevance"}
    raw = " ".join(x for x in (first(params, "query"), free_text(params)) if x)
    if (m := _YEARS.search(raw)):
        n = _NUM.get(m.group(1).lower()) or (int(m.group(1)) if m.group(1).isdigit() else None)
        if n:
            qp["filter"] = f"from-pub-date:{datetime.now(timezone.utc).year - n}-01-01"
    try:
        _, js = await f.get_json(CROSSREF, qp, timeout=timeout, deadline=deadline)
        msg = js["message"]
        items, total = msg["items"], int(msg["total-results"])
    except SourceError as e:
        return soft("unavailable", f"The Crossref API was unavailable ({e.kind}), so no papers are listed rather than guessed.", **blank, query=q)
    except (KeyError, TypeError, ValueError):
        return soft("unavailable", "Crossref returned an unreadable response.", **blank, query=q)
    papers = []
    for it in items:
        title = (it.get("title") or [None])[0]
        if not title or not it.get("DOI"):
            continue
        year = ((it.get("issued") or {}).get("date-parts") or [[None]])[0][0]
        au = it.get("author") or []
        first_author = " ".join(x for x in (au[0].get("given"), au[0].get("family")) if x) if au else None
        papers.append({"title": re.sub(r"\s+", " ", title).strip(), "doi": it["DOI"], "year": year, "first_author": first_author,
                       "venue": (it.get("container-title") or [None])[0], "citations": it.get("is-referenced-by-count"), "url": "https://doi.org/" + it["DOI"]})
    if not papers:
        return soft("not_found", f"Crossref has no scholarly works matching '{q}', so no papers are listed.", **{**blank, "total_matches": 0}, query=q)
    lines = "; ".join(f"{p['title']} ({p['first_author'] or 'unknown author'}, {p['year']}), doi:{p['doi']}" for p in papers[:5])
    answer = f"Crossref lists {total:,} scholarly works matching '{q}'. Top results by relevance: {lines}."
    return ok(answer, 0.85, query=q, paper_titles=[p["title"] for p in papers], dois=[p["doi"] for p in papers], total_matches=total, papers=papers, brief=answer[:300],
              source="Crossref")


def _gdelt_query(topic: str) -> str:
    words = re.sub(r"[^\w\s'&-]", " ", re.sub(r"^(?:the|a|an)\s+", "", topic.strip(), flags=re.I)).split()
    q = " ".join(words)
    return f'"{q}" sourcelang:english' if len(words) > 1 else f"{q} sourcelang:english"


async def _gdelt(f: Fetcher, topic: str, span: str, timeout: float, deadline: float | None) -> list[dict[str, Any]] | None:
    """-> articles, or None when the rate limiter would exceed the request deadline. Raises SourceError."""
    key = (topic.lower(), span)
    hit = _NEWS_CACHE.get(key)
    if hit and time.monotonic() - hit[0] < NEWS_TTL:
        return hit[1]
    wait = 5.0 if deadline is None else deadline - time.monotonic() - 1.0
    if wait <= 0 or not await _GDELT_LIMIT.acquire(wait):
        return None
    _, js = await f.get_json(GDELT, {"query": _gdelt_query(topic), "mode": "artlist", "format": "json", "maxrecords": 25, "sort": "datedesc", "timespan": span},
                             timeout=timeout, deadline=deadline)
    items, seen = [], set()
    for a in (js or {}).get("articles", []) if isinstance(js, dict) else []:
        title = re.sub(r"\s+", " ", str(a.get("title") or "")).strip()
        if not title or title.lower() in seen or urlsplit(str(a.get("url"))).scheme != "https":
            continue
        seen.add(title.lower())
        items.append({"title": title, "url": a["url"], "source": a.get("domain"), "published": a.get("seendate")})
        if len(items) >= MAX_HEADLINES:
            break
    _NEWS_CACHE[key] = (time.monotonic(), items)
    return items


async def news_headlines(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    blank = {"headlines": None, "urls": None, "top_headline": None}
    topic = _topic(params, "topic", "query")
    if not topic:
        return soft("no_topic", "No topic was found in the request, so no headlines are listed. Supply topic (for example the tech industry).", **blank)
    try:
        items = await _gdelt(f, topic, "1d", timeout, deadline)
        window = "past 24 hours"
        if items is not None and len(items) < 3:  # a quiet topic: widen to a week rather than return nothing
            wider = await _gdelt(f, topic, "1week", timeout, deadline)
            if wider:
                items, window = wider, "past 7 days"
    except SourceError as e:
        return soft("unavailable", f"The news index was unavailable ({e.kind}), so no headlines are listed rather than guessed.", **blank, topic=topic)
    if items is None:
        return soft("unavailable", "The news index allows one request every few seconds and is busy, so no headlines are listed right now.", **blank, topic=topic)
    if not items:
        return soft("not_found", f"No recent English-language headlines were found for '{topic}'.", **blank, topic=topic)
    heads = [i["title"] for i in items]
    answer = f"Top headlines for '{topic}' ({window}, GDELT news index): " + "; ".join(f"{h} ({i['source']})" if i["source"] else h for h, i in zip(heads[:5], items)) + "."
    return ok(answer, 0.8, topic=topic, headlines=heads, urls=[i["url"] for i in items], top_headline=heads[0], window=window, items=items, source="GDELT DOC 2.0")
