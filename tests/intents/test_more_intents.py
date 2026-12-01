"""STORM_ALERT, SPORTS_SCORE, GAME_RESULT, VALIDATOR_PERFORMANCE_VERIFY, TOKEN_HOLDER_COUNT, ACADEMIC_SEARCH, NEWS_HEADLINES (payloads from live services, 2026-11-28)."""
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from app.intents import search, staking, storm
from app.intents.forecast import clean_params
from app.intents.weather import parse_location
from app.main import MORE_ROUTES, create_app
from app.sources.base import RateLimiter

OM_GEO = "https://geocoding-api.open-meteo.com/v1/search"
OM_FC = "https://api.open-meteo.com/v1/forecast"
NWS = "https://api.weather.gov/alerts/active"
ESPN = "https://site.api.espn.com/apis/site/v2/sports/basketball/nba/scoreboard"
BEACON_A = "https://ethereum-beacon-api.publicnode.com/eth/v1/beacon/states/finalized/validators/{}"
BEACON_B = "https://lodestar-mainnet.chainsafe.io/eth/v1/beacon/states/finalized/validators/{}"
BLOCKSCOUT = "https://eth.blockscout.com/api/v2/tokens/{}"
CROSSREF = "https://api.crossref.org/works"
GDELT = "https://api.gdeltproject.org/api/v2/doc/doc"


@pytest.fixture
def client(settings, mock):
    with TestClient(create_app(settings)) as c:
        yield c


def ask(client, route, **p):
    r = client.get(route, params=p)
    assert r.status_code == 200
    return r.json()


@pytest.mark.parametrize("route,intent", MORE_ROUTES)
def test_every_route_is_a_soft_200_without_input(client, mock, route, intent):
    j = ask(client, route)
    assert j["outcome"] != "ok" and j["answer"] and j["confidence"] == 0.0


# ---- STORM_ALERT ------------------------------------------------------------------------------------------------------------
def geocode(mock, name="Miami", admin1="Florida", country="United States", lat=25.77427, lon=-80.19366):
    mock.get(OM_GEO).respond(200, json={"results": [{"name": name, "admin1": admin1, "country": country, "latitude": lat, "longitude": lon, "population": 400000}]})


def om(mock, gust=26.0, rain=0.0, code=3, hours=24):
    mock.get(OM_FC).respond(200, json={"hourly": {"time": [f"2026-11-28T{9 + i:02d}:00"[:16] if 9 + i < 24 else "2026-11-29T00:00" for i in range(hours)],
                                                   "wind_gusts_10m": [gust] * hours, "precipitation": [rain] * hours, "weather_code": [code] * hours}})


def test_storm_calm_weather_is_low_and_says_alerts_were_not_checked_outside_the_us(client, mock):
    geocode(mock, "Lisbon", "Lisbon", "Portugal", 38.7, -9.1)
    om(mock)
    mock.get(NWS).respond(404)
    j = ask(client, "/storm-alert", location="Lisbon", window_hours="24")
    assert j["risk_level"] == "low" and j["risk_score"] == 0 and j["official_alerts_checked"] is False and "only checked for US" in j["answer"]


def test_storm_high_wind_and_thunderstorm_raises_the_score(client, mock):
    geocode(mock)
    om(mock, gust=95.0, rain=12.0, code=95)
    mock.get(NWS).respond(200, json={"features": []})
    j = ask(client, "/storm-alert", location="Miami, Florida")
    assert j["risk_level"] == "severe" and j["risk_score"] == 100 and j["peak_gust_kmh"] == 95.0 and j["official_alerts_checked"] is True


def test_storm_an_official_nws_warning_sets_a_floor_even_when_the_forecast_looks_calm(client, mock):
    geocode(mock)
    om(mock)
    mock.get(NWS).respond(200, json={"features": [{"properties": {"event": "Hurricane Warning", "severity": "Extreme", "headline": "Hurricane Warning", "expires": "2026-11-29T00:00:00Z"}}]})
    j = ask(client, "/storm-alert", question="Is there a hurricane warning in effect for Miami, Florida right now?")
    assert j["risk_score"] == 90 and j["risk_level"] == "severe" and j["active_alerts"][0]["event"] == "Hurricane Warning"
    assert mock.calls[0].request.url.params["name"] == "Miami"


def test_storm_forecast_source_down_is_unavailable_never_a_low_score(client, mock):
    geocode(mock)
    mock.get(OM_FC).respond(503)
    mock.get(NWS).respond(200, json={"features": []})
    j = ask(client, "/storm-alert", location="Miami")
    assert j["outcome"] == "unavailable" and j["risk_score"] is None


def test_storm_score_function():
    assert storm.score(10, 0, 0, set()) == (0, [])
    assert storm.score(65, 0, 0, set())[0] == 65 and storm.score(0, 25, 0, set())[0] == 30 and storm.score(130, 30, 60, {99})[0] == 100
    assert storm.level(0) == "low" and storm.level(20) == "moderate" and storm.level(45) == "high" and storm.level(70) == "severe"


@pytest.mark.parametrize("q,place", [("Is there a hurricane warning in effect for Miami, Florida right now?", "Miami, Florida"), ("weather in Springfield, Illinois tomorrow", "Springfield, Illinois"),
                                     ("What is the forecast for Lisbon over the next 3 days?", "Lisbon"), ("Is there a storm warning for the city of London?", "London")])
def test_place_is_taken_from_the_last_preposition_phrase(q, place):
    assert parse_location(clean_params({"question": q})) == ("place:" + place, None, None)


# ---- SPORTS_SCORE / GAME_RESULT ---------------------------------------------------------------------------------------------
def event(home, away, hs, as_, state="post", desc="Final", completed=True, date="2026-11-28T00:00Z", home_won=None):
    st = {"state": state, "description": desc, "detail": desc, "completed": completed}
    return {"name": f"{away['displayName']} at {home['displayName']}", "date": date, "status": {"type": st}, "competitions": [{"competitors": [
        {"homeAway": "home", "team": home, "score": str(hs), "winner": hs > as_ if completed else False},
        {"homeAway": "away", "team": away, "score": str(as_), "winner": as_ > hs if completed else False}]}]}


KNICKS = {"displayName": "New York Knicks", "shortDisplayName": "Knicks", "name": "Knicks", "location": "New York"}
HEAT = {"displayName": "Miami Heat", "shortDisplayName": "Heat", "name": "Heat", "location": "Miami"}
INTER = {"displayName": "Inter Miami CF", "shortDisplayName": "Inter Miami", "name": "Inter Miami CF", "location": "Miami"}
CREW = {"displayName": "Columbus Crew", "shortDisplayName": "Columbus", "name": "Crew", "location": "Columbus"}


def boards(mock, nba=(), mls=(), nba_by_day=None):
    """Same boards for every date, unless `nba_by_day` maps days-back (0 = today, ET) to that day's NBA events."""
    def nba_board(request):
        if nba_by_day is None:
            return httpx.Response(200, json={"events": list(nba)})
        day = request.url.params["dates"]
        back = next((b for b in range(5) if (datetime.now(timezone.utc) - timedelta(hours=5) - timedelta(days=b)).strftime("%Y%m%d") == day), None)
        return httpx.Response(200, json={"events": list(nba_by_day.get(back, []))})
    mock.get("https://site.api.espn.com/apis/site/v2/sports/basketball/nba/scoreboard").mock(side_effect=nba_board)
    mock.get("https://site.api.espn.com/apis/site/v2/sports/soccer/usa.1/scoreboard").respond(200, json={"events": list(mls)})
    mock.get(host="site.api.espn.com").respond(200, json={"events": []})


def test_game_result_names_the_winner_from_the_final_score(client, mock):
    boards(mock, nba=[event(KNICKS, HEAT, 105, 108)])
    j = ask(client, "/game-result", game="Heat vs Knicks")
    assert j["winner"] == "Miami Heat" and (j["home_score"], j["away_score"]) == (105, 108) and j["home_team"] == "New York Knicks" and "Miami Heat won" in j["answer"]


def test_game_result_prefers_the_longer_team_name_match(client, mock):
    boards(mock, nba=[event(KNICKS, HEAT, 105, 108)], mls=[event(CREW, INTER, 1, 0, date="2026-11-28T01:00Z")])
    j = ask(client, "/game-result", game="Who won the Miami Heat game last night?")
    assert j["winner"] == "Miami Heat" and j["note"] is None


def test_game_result_never_gives_a_winner_for_a_game_in_progress(client, mock):
    boards(mock, nba=[event(KNICKS, HEAT, 50, 48, state="in", desc="In Progress", completed=False)])
    j = ask(client, "/game-result", game="Knicks")
    assert j["outcome"] == "not_completed" and j["winner"] is None


def test_game_result_looks_past_tonights_scheduled_game_to_last_nights_final(client, mock):
    scheduled = event(KNICKS, HEAT, 0, 0, state="pre", desc="Scheduled", completed=False, date="2026-11-29T00:30Z")
    boards(mock, nba_by_day={0: [scheduled], 1: [event(KNICKS, HEAT, 105, 108)]})
    j = ask(client, "/game-result", game="Who won the Heat game last night?")
    assert j["outcome"] == "ok" and j["winner"] == "Miami Heat" and (j["home_score"], j["away_score"]) == (105, 108)


def test_two_named_teams_never_return_a_different_fixture_of_one_of_them(client, mock):
    lakers = {"displayName": "Los Angeles Lakers", "shortDisplayName": "Lakers", "name": "Lakers", "location": "Los Angeles"}
    spurs = {"displayName": "San Antonio Spurs", "shortDisplayName": "Spurs", "name": "Spurs", "location": "San Antonio"}
    boards(mock, nba=[event(spurs, lakers, 99, 96)])
    j = ask(client, "/sports-score", game="Lakers vs Celtics")
    assert j["outcome"] == "not_found" and j["home_score"] is None
    assert ask(client, "/sports-score", game="Lakers")["away_score"] == 96  # one team named: its game is the answer


def test_sports_score_prefers_a_started_game_over_tonights_unstarted_one(client, mock):
    scheduled = event(KNICKS, HEAT, 0, 0, state="pre", desc="Scheduled", completed=False, date="2026-11-29T00:30Z")
    boards(mock, nba_by_day={0: [scheduled], 1: [event(KNICKS, HEAT, 105, 108)]})
    j = ask(client, "/sports-score", game="Heat vs Knicks")
    assert (j["home_score"], j["away_score"]) == (105, 108)
    boards(mock, nba_by_day={0: [scheduled]})
    assert ask(client, "/sports-score", game="Heat vs Knicks")["outcome"] == "not_started"


def test_sports_score_returns_a_live_game(client, mock):
    boards(mock, nba=[event(KNICKS, HEAT, 50, 48, state="in", desc="In Progress", completed=False)])
    j = ask(client, "/sports-score", game="Knicks")
    assert (j["home_score"], j["away_score"], j["status"]) == (50, 48, "In Progress") and "in progress" in j["answer"]


def test_sports_unknown_team_is_not_found(client, mock):
    boards(mock)
    j = ask(client, "/sports-score", game="Springfield Isotopes")
    assert j["outcome"] == "not_found" and j["home_score"] is None


def test_sports_source_down_is_unavailable_not_not_found(client, mock):
    mock.get(host="site.api.espn.com").respond(503)
    assert ask(client, "/sports-score", game="Knicks")["outcome"] == "unavailable"


# ---- VALIDATOR_PERFORMANCE_VERIFY -------------------------------------------------------------------------------------------
def validator(index=1, eff="32000000000", bal="32097920814", slashed=False, status="active_ongoing", exit_epoch="18446744073709551615"):
    return {"data": {"index": str(index), "balance": bal, "status": status, "validator": {"pubkey": "0x" + "ab" * 48, "effective_balance": eff, "slashed": slashed,
                                                                                     "activation_epoch": "0", "exit_epoch": exit_epoch}}}


def test_validator_two_operators_agree(client, mock):
    mock.get(BEACON_A.format("1")).respond(200, json=validator())
    mock.get(BEACON_B.format("1")).respond(200, json=validator())
    j = ask(client, "/validator-performance", validator_index="1")
    assert j["effective_balance"] == 32000000000 and j["effective_balance_eth"] == 32.0 and j["slashed"] is False and j["confidence"] == 0.95 and j["exit_epoch"] is None
    assert "not provided" in j["answer"]


def test_validator_disagreement_gives_no_data(client, mock):
    mock.get(BEACON_A.format("1")).respond(200, json=validator())
    mock.get(BEACON_B.format("1")).respond(200, json=validator(slashed=True, eff="31000000000"))
    j = ask(client, "/validator-performance", validator_index="1")
    assert j["outcome"] == "conflicting" and j["effective_balance"] is None


def test_validator_one_operator_down_is_lower_confidence(client, mock):
    mock.get(BEACON_A.format("1")).respond(503)
    mock.get(BEACON_B.format("1")).respond(200, json=validator())
    j = ask(client, "/validator-performance", validator_index="1")
    assert j["effective_balance"] == 32000000000 and j["confidence"] == 0.7


def test_validator_unknown_index_is_not_found(client, mock):
    mock.get(BEACON_A.format("99999999")).respond(400, json={"message": "not found"})
    mock.get(BEACON_B.format("99999999")).respond(400, json={"message": "not found"})
    assert ask(client, "/validator-performance", validator_index="99999999")["outcome"] == "not_found"


def test_parse_validator_does_not_read_unrelated_numbers():
    assert staking.parse_validator({"validator_index": "412903"}) == "412903"
    assert staking.parse_validator({"question": "uptime of validator index 412903 over the last 30 days"}) == "412903"
    assert staking.parse_validator({"question": "how did it do over the last 30 days"}) is None
    assert staking.parse_validator({"pubkey": "0x" + "ab" * 48}) == "0x" + "ab" * 48


# ---- TOKEN_HOLDER_COUNT -----------------------------------------------------------------------------------------------------
USDT = "0xdAC17F958D2ee523a2206206994597C13D831ec7"


def test_token_holder_count(client, mock):
    mock.get(BLOCKSCOUT.format(USDT)).respond(200, json={"address_hash": USDT, "holders_count": "17030543", "symbol": "USDT", "name": "Tether"})
    j = ask(client, "/token-holders", token=USDT, chain="ethereum")
    assert j["holders_count"] == 17030543 and j["token_symbol"] == "USDT" and j["chain"] == "eth"


def test_token_holder_count_resolves_a_known_symbol(client, mock):
    mock.get(BLOCKSCOUT.format(USDT)).respond(200, json={"holders_count": "5", "symbol": "USDT"})
    assert ask(client, "/token-holders", token="USDT")["holders_count"] == 5


def test_token_holder_count_other_chains_are_not_supported_not_estimated(client, mock):
    j = ask(client, "/token-holders", token="USDC", chain="base")
    assert j["outcome"] == "chain_not_supported" and j["holders_count"] is None and not mock.calls


def test_token_holder_count_unknown_contract_and_outage(client, mock):
    mock.get(BLOCKSCOUT.format("0x" + "1" * 40)).respond(404)
    assert ask(client, "/token-holders", token="0x" + "1" * 40)["outcome"] == "not_found"
    mock.get(BLOCKSCOUT.format(USDT)).respond(503)
    assert ask(client, "/token-holders", token=USDT)["outcome"] == "unavailable"


# ---- ACADEMIC_SEARCH --------------------------------------------------------------------------------------------------------
def crossref_body(n=2, total=1409756):
    return {"status": "ok", "message": {"total-results": total, "items": [
        {"title": [f"Paper {i}"], "DOI": f"10.1/{i}", "author": [{"given": "Ada", "family": "Lovelace"}], "issued": {"date-parts": [[2025]]}, "container-title": ["Journal"],
         "is-referenced-by-count": 5} for i in range(n)]}}


def test_academic_search_lists_titles_and_dois_as_published(client, mock):
    mock.get(CROSSREF).respond(200, json=crossref_body())
    j = ask(client, "/academic-search", query="Find peer-reviewed papers on CRISPR gene editing published in the last two years.")
    assert j["paper_titles"] == ["Paper 0", "Paper 1"] and j["dois"] == ["10.1/0", "10.1/1"] and j["total_matches"] == 1409756 and j["query"] == "CRISPR gene editing"
    sent = mock.calls[0].request.url.params
    assert sent["query"] == "CRISPR gene editing" and sent["filter"].startswith("from-pub-date:20")


def test_academic_search_no_results_and_outage(client, mock):
    mock.get(CROSSREF).respond(200, json={"status": "ok", "message": {"total-results": 0, "items": []}})
    assert ask(client, "/academic-search", query="zzzxxyy")["outcome"] == "not_found"
    mock.get(CROSSREF).respond(503)
    assert ask(client, "/academic-search", query="crispr")["outcome"] == "unavailable"


# ---- NEWS_HEADLINES ---------------------------------------------------------------------------------------------------------
@pytest.fixture(autouse=True)
def _fresh_news_state():
    search._NEWS_CACHE.clear()
    search._GDELT_LIMIT = RateLimiter(1000, 1.0)  # the 5.5 s production limiter would make every test wait
    yield
    search._GDELT_LIMIT = RateLimiter(1, 5.5)
    search._NEWS_CACHE.clear()


def gdelt_body(n=4):
    return {"articles": [{"url": f"https://example.com/a{i}", "title": f"Headline {i}", "seendate": "20261128T014500Z", "domain": f"o{i}.example", "language": "English"} for i in range(n)]}


def test_news_headlines_come_from_gdelt_with_links(client, mock):
    mock.get(GDELT).respond(200, json=gdelt_body())
    j = ask(client, "/news-headlines", topic="the tech industry")
    assert j["headlines"][0] == "Headline 0" and j["top_headline"] == "Headline 0" and j["urls"][0] == "https://example.com/a0" and j["window"] == "past 24 hours"
    sent = mock.calls[0].request.url.params
    assert sent["query"] == '"tech industry" sourcelang:english' and sent["timespan"] == "1d"


def test_news_quiet_topic_widens_to_a_week_then_reports_not_found(client, mock):
    mock.get(GDELT, params={"timespan": "1d"}).respond(200, json=gdelt_body(1))
    mock.get(GDELT, params={"timespan": "1week"}).respond(200, json=gdelt_body(5))
    assert ask(client, "/news-headlines", topic="obscure")["window"] == "past 7 days"
    mock.routes.clear()  # earlier routes would shadow the new one
    mock.get(GDELT).respond(200, json={})
    assert ask(client, "/news-headlines", topic="nothing")["outcome"] == "not_found"


def test_news_second_identical_ask_is_served_from_the_cache(client, mock):
    mock.get(GDELT).respond(200, json=gdelt_body())
    ask(client, "/news-headlines", topic="bitcoin")
    ask(client, "/news-headlines", topic="bitcoin")
    assert len(mock.calls) == 1


def test_news_busy_limiter_is_unavailable_not_an_empty_list(client, mock):
    search._GDELT_LIMIT = RateLimiter(1, 60.0)
    search._GDELT_LIMIT._stamps.append(time.monotonic())  # the single slot in this minute is already taken
    j = ask(client, "/news-headlines", topic="bitcoin")
    assert j["outcome"] == "unavailable" and j["headlines"] is None and not mock.calls


def test_news_outage_and_non_json_reply(client, mock):
    mock.get(GDELT).respond(503)
    assert ask(client, "/news-headlines", topic="x")["outcome"] == "unavailable"
    mock.get(GDELT).respond(200, text="Please limit requests to one every 5 seconds")
    assert ask(client, "/news-headlines", topic="y")["outcome"] == "unavailable"


def test_topic_extraction():
    assert search._topic({"query": "Find peer-reviewed papers on CRISPR gene editing published in the last two years."}, "query") == "CRISPR gene editing"
    assert search._topic({"question": "Give me today's top headlines about the tech industry."}, "topic") == "the tech industry"
    assert search._topic({"topic": "bitcoin"}, "topic") == "bitcoin" and search._topic({}, "topic") is None
