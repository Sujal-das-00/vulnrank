"""SPORTS_SCORE_GENERAL (live or latest score) and GAME_RESULT_GENERAL (final outcome of a completed game), from ESPN's public scoreboards.

Covers the NBA, WNBA, NFL, MLB, NHL and the top European/US soccer competitions. Games are looked up for today and the two previous days (ET);
a fixture that is not on those scoreboards is "not found", never a guessed score.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from app.intents.common import first, free_text, ok, soft
from app.sources.base import Fetcher, SourceError

ESPN = "https://site.api.espn.com/apis/site/v2/sports/{sport}/{league}/scoreboard"
LEAGUES = [("basketball", "nba"), ("football", "nfl"), ("baseball", "mlb"), ("hockey", "nhl"), ("basketball", "wnba"), ("soccer", "eng.1"), ("soccer", "esp.1"),
           ("soccer", "ger.1"), ("soccer", "ita.1"), ("soccer", "fra.1"), ("soccer", "uefa.champions"), ("soccer", "usa.1")]
DAYS_BACK = 3
SOFT = frozenset({400})


def _names(team: dict[str, Any]) -> set[str]:
    out = {str(team.get(k) or "").lower() for k in ("displayName", "shortDisplayName", "name", "location")}
    return {n for n in out if len(n) >= 3}


def _mentions(text: str, name: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", text) is not None


def _event(e: dict[str, Any], league: str, text: str) -> dict[str, Any] | None:
    try:
        comp = e["competitions"][0]
        sides = {c["homeAway"]: c for c in comp["competitors"]}
        home, away = sides["home"], sides["away"]
    except (KeyError, IndexError, TypeError):
        return None
    lens = [max((len(n) for n in _names(s["team"]) if _mentions(text, n)), default=0) for s in (home, away)]  # longest matched name per side
    hit, sides = sum(lens), sum(1 for x in lens if x)
    if not hit:
        return None
    st = (e.get("status") or {}).get("type") or {}
    def pts(s):
        try:
            return int(s.get("score"))
        except (TypeError, ValueError):
            return None
    winner = next((s["team"]["displayName"] for s in (home, away) if s.get("winner")), None)
    return {"hit": hit, "sides": sides, "league": league.upper() if "." not in league else league, "name": e.get("name"), "date": e.get("date"), "state": st.get("state"),
            "status": st.get("description") or st.get("name"), "detail": st.get("detail"), "completed": bool(st.get("completed")),
            "home_team": home["team"]["displayName"], "away_team": away["team"]["displayName"], "home_score": pts(home), "away_score": pts(away), "winner": winner}


async def _board(f: Fetcher, sport: str, league: str, day: str, text: str, timeout: float, deadline: float | None):
    try:
        _, js = await f.get_json(ESPN.format(sport=sport, league=league), {"dates": day}, timeout=timeout, deadline=deadline, soft_statuses=SOFT)
    except SourceError as e:
        return [], e.kind
    return [x for e in (js or {}).get("events", []) if (x := _event(e, league, text))], "available"


# "Lakers vs Celtics", "Heat v Knicks", "Arsenal against Chelsea", "Celtics @ Lakers": the request names a fixture between two teams
_VS = re.compile(r"\b(?:vs\.?|v|versus|against)\b|@", re.I)


async def find_games(f: Fetcher, text: str, kind: str, timeout: float, deadline: float | None):
    """Newest-day-first search for games that really answer the request. -> (matches, pending, errors, days_checked).

    A game qualifies only if it has the requested state (a result needs a finished game; a score needs one that has started) and, when the
    request names two teams, BOTH are in it: another game of one of those teams is a different fixture and is never substituted.
    `pending` holds qualifying-but-wrong-state games (not started / not finished), used only to explain why there is no answer."""
    today = datetime.now(timezone.utc) - timedelta(hours=5)  # US Eastern, which is how ESPN dates its scoreboards
    need = 2 if _VS.search(text) else 1
    matches: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    errors = checked = 0
    for back in range(DAYS_BACK):
        day = (today - timedelta(days=back)).strftime("%Y%m%d")
        res = await asyncio.gather(*(_board(f, s, l, day, text, timeout, deadline) for s, l in LEAGUES))
        checked += 1
        errors += sum(1 for _, st in res if st != "available")
        for rows, _ in res:
            for m in rows:
                if m["sides"] < need:
                    continue
                right_state = m["completed"] if kind == "result" else m["state"] != "pre"
                (matches if right_state else pending).append(m)
        if matches:
            break
    return matches, pending, errors, checked


def _query(params: dict[str, Any]) -> str:
    return " ".join(x for x in (first(params, "game", "team", "match", "fixture", "event"), free_text(params)) if x).lower()


def _blank(kind: str) -> dict[str, Any]:
    b = {"home_team": None, "away_team": None, "home_score": None, "away_score": None, "status": None, "date": None}
    return {**b, "winner": None} if kind == "result" else b


def _pick(matches: list[dict[str, Any]], kind: str):
    best = max(m["hit"] for m in matches)
    pool = [m for m in matches if m["hit"] == best]
    if kind == "result":
        return max(pool, key=lambda m: m["date"] or ""), pool
    live = [m for m in pool if m["state"] == "in"]
    return (live[0] if live else max(pool, key=lambda m: m["date"] or "")), pool


async def _run(f: Fetcher, params: dict[str, Any], timeout: float, deadline: float | None, kind: str) -> dict[str, Any]:
    text = _query(params)
    if not text:
        return soft("no_game", "No game or team was named, so no score is given. Supply game (for example Lakers vs Celtics).", **_blank(kind))
    matches, pending, errors, days = await find_games(f, text, kind, timeout, deadline)
    if not matches and pending:
        g = max(pending, key=lambda m: m["date"] or "")
        why = "has not finished" if kind == "result" else "has not started"
        return soft("not_completed" if kind == "result" else "not_started", f"{g['away_team']} at {g['home_team']} {why} ({g['status']}), so there is no {'final result' if kind == 'result' else 'score'} yet.",
                    **{**_blank(kind), "home_team": g["home_team"], "away_team": g["away_team"], "status": g["status"], "date": g["date"]})
    if not matches:
        if errors:
            return soft("unavailable", "The scoreboard source was unavailable, so no score is given rather than a guess.", **_blank(kind))
        return soft("not_found", f"No game involving a team named in the request was found on the NBA, WNBA, NFL, MLB, NHL or major soccer scoreboards for the last {days} days, so no score is given.", **_blank(kind))
    m, pool = _pick(matches, kind)
    scored = m["home_score"] is not None and m["away_score"] is not None
    line = f"{m['away_team']} {m['away_score']} at {m['home_team']} {m['home_score']}" if scored else f"{m['away_team']} at {m['home_team']}"
    if kind == "result":
        tie = scored and m["home_score"] == m["away_score"]
        answer = f"Final: {line}. " + (f"{m['winner']} won." if m["winner"] and not tie else "The game ended level." if tie else "No winner is recorded.")
    else:
        answer = f"{line} ({m['detail'] or m['status']}). " + ("This game is in progress." if m["state"] == "in" else "This game is finished." if m["completed"] else "This game has not started.")
    note = "Several fixtures matched; the most recent one is shown." if len(pool) > 1 else None
    return ok(answer + (" " + note if note else ""), 0.9 if len(pool) == 1 else 0.7, home_team=m["home_team"], away_team=m["away_team"], home_score=m["home_score"],
              away_score=m["away_score"], status=m["status"], date=m["date"], league=m["league"], winner=m["winner"] if kind == "result" else None, completed=m["completed"],
              source="ESPN scoreboard", note=note)


async def sports_score(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    return await _run(f, params, timeout, deadline, "score")


async def game_result(f: Fetcher, params: dict[str, Any], *, timeout: float, deadline: float | None) -> dict[str, Any]:
    return await _run(f, params, timeout, deadline, "result")
