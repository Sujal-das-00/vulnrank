"""STOCK_PRICE_US_EQUITY, IP_GEOLOCATION_GENERAL, MACRO_ECONOMIC_INDICATOR_GENERAL, WEATHER_FORECAST_GENERAL, FINANCIAL_DATA_GENERAL.

Upstreams are mocked with payloads copied from the live services on 2026-11-28; no network.
"""
import pytest
from fastapi.testclient import TestClient

from app.intents import forecast, ipgeo, macro, stocks
from app.main import DATA_ROUTES, create_app

NASDAQ_INFO = "https://api.nasdaq.com/api/quote/{}/info"
NASDAQ_SUMMARY = "https://api.nasdaq.com/api/quote/{}/summary"
CNBC = "https://quote.cnbc.com/quote-html-webservice/restQuote/symbolType/symbol"
IPWHO = "https://ipwho.is/{}"
IPAPI_IS = "https://api.ipapi.is/"
WB = "https://api.worldbank.org/v2/country/{}/indicator/{}"
CP_SEARCH = "https://api.coinpaprika.com/v1/search/"
CP_TICKER = "https://api.coinpaprika.com/v1/tickers/{}"
OM_GEO = "https://geocoding-api.open-meteo.com/v1/search"
OM_FC = "https://api.open-meteo.com/v1/forecast"


@pytest.fixture
def client(settings, mock):
    with TestClient(create_app(settings)) as c:
        yield c


def ask(client, route, **p):
    r = client.get(route, params=p)
    assert r.status_code == 200
    return r.json()


@pytest.mark.parametrize("route,intent", DATA_ROUTES)
def test_every_data_route_is_a_soft_200_without_input(client, mock, route, intent):
    j = ask(client, route)
    assert j["outcome"] != "ok" and j["answer"] and j["confidence"] == 0.0


# ---- STOCK_PRICE_US_EQUITY --------------------------------------------------------------------------------------------------
def nasdaq(mock, t, price, name="Apple Inc. Common Stock", cls="stocks"):
    body = {"data": {"symbol": t, "companyName": name, "primaryData": {"lastSalePrice": f"${price}", "lastTradeTimestamp": "Nov 27, 2026"}}, "status": {"rCode": 200}}
    mock.get(NASDAQ_INFO.format(t), params={"assetclass": cls}).respond(200, json=body)


def nasdaq_unknown(mock, t):
    mock.get(NASDAQ_INFO.format(t)).respond(200, json={"data": None, "message": None, "status": {"rCode": 400, "bCodeMessage": [{"errorMessage": "Symbol not exists."}]}})


def cnbc(mock, price, code=0, currency="USD"):
    q = {"symbol": "AAPL", "code": code} if code else {"symbol": "AAPL", "name": "Apple Inc.", "last": str(price), "last_time": "2026-11-27", "code": 0, "currencyCode": currency}
    mock.get(CNBC).respond(200, json={"FormattedQuoteResult": {"FormattedQuote": [q]}})


def test_stock_price_two_sources_agree(client, mock):
    nasdaq(mock, "AAPL", "358.54")
    cnbc(mock, "358.54")
    j = ask(client, "/stock-price", ticker="AAPL")
    assert j["price_usd"] == 358.54 and j["outcome"] == "ok" and j["confidence"] == 0.97 and j["ticker"] == "AAPL" and j["price_as_of"] == "Nov 27, 2026"


def test_stock_price_reads_a_company_name_in_a_question(client, mock):
    nasdaq(mock, "TSLA", "400.00", "Tesla, Inc. Common Stock")
    cnbc(mock, "400.00")
    j = ask(client, "/stock-price", question="What is the current share price of Tesla?")
    assert j["ticker"] == "TSLA" and j["price_usd"] == 400.0


def test_stock_price_falls_back_to_cnbc_when_nasdaq_is_down(client, mock):
    mock.get(NASDAQ_INFO.format("AAPL")).respond(503)
    cnbc(mock, "358.54")
    j = ask(client, "/stock-price", ticker="AAPL")
    assert j["price_usd"] == 358.54 and j["source"] == "CNBC" and j["confidence"] == 0.9


def test_stock_price_disagreement_keeps_nasdaq_with_low_confidence(client, mock):
    nasdaq(mock, "AAPL", "358.54")
    cnbc(mock, "372.00")
    j = ask(client, "/stock-price", ticker="AAPL")
    assert j["price_usd"] == 358.54 and j["confidence"] == 0.6 and "differ" in j["note"]


def test_stock_price_unknown_ticker_is_not_found_never_a_price(client, mock):
    nasdaq_unknown(mock, "ZZZZ")
    mock.get(NASDAQ_INFO.format("ZZZZ"), params={"assetclass": "etf"}).respond(200, json={"data": None, "status": {"rCode": 400}})
    cnbc(mock, None, code=1)
    j = ask(client, "/stock-price", ticker="ZZZZ")
    assert j["price_usd"] is None and j["outcome"] == "not_found"


def test_stock_price_both_sources_down_is_unavailable_not_zero(client, mock):
    mock.get(NASDAQ_INFO.format("AAPL")).respond(503)
    mock.get(CNBC).respond(503)
    j = ask(client, "/stock-price", ticker="AAPL")
    assert j["price_usd"] is None and j["outcome"] == "unavailable"


def test_stock_price_falls_through_to_etf_listing(client, mock):
    mock.get(NASDAQ_INFO.format("SPY"), params={"assetclass": "stocks"}).respond(200, json={"data": None, "status": {"rCode": 400}})
    nasdaq(mock, "SPY", "728.68", "State Street SPDR S&P 500 ETF Trust", cls="etf")
    cnbc(mock, "728.68")
    assert ask(client, "/stock-price", ticker="SPY")["price_usd"] == 728.68


def test_parse_ticker():
    assert stocks.parse_ticker({"ticker": "aapl"}) == "AAPL"
    assert stocks.parse_ticker({"question": "What is the current share price of Apple (AAPL)?"}) == "AAPL"
    assert stocks.parse_ticker({"question": "price of $nvda today"}) == "NVDA"
    assert stocks.parse_ticker({"question": "what is Microsoft trading at"}) == "MSFT"
    assert stocks.parse_ticker({"ticker": "BRK-B"}) == "BRK.B"
    assert stocks.parse_ticker({"question": "what is the price"}) is None and stocks.parse_ticker({}) is None


# ---- IP_GEOLOCATION_GENERAL -------------------------------------------------------------------------------------------------
def ipwho(mock, ip="8.8.8.8", country="United States", city="San Jose"):
    mock.get(IPWHO.format(ip)).respond(200, json={"ip": ip, "success": True, "country": country, "country_code": "US", "region": "California", "city": city,
                                                  "latitude": 37.3393939, "longitude": -121.8949553, "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC"},
                                                  "timezone": {"id": "America/Los_Angeles"}})


def ipapi_is(mock, country="United States"):
    mock.get(IPAPI_IS).respond(200, json={"ip": "8.8.8.8", "is_bogon": False, "company": "Google LLC", "asn": "AS15169 Google LLC", "city": "Mountain View",
                                          "region": "California", "country": country, "lat": 37.38605, "lon": -122.08385, "timezone": "America/Los_Angeles"})


def test_ip_geolocation_both_databases_agree(client, mock):
    ipwho(mock)
    ipapi_is(mock)
    j = ask(client, "/ip-geolocation", ip="8.8.8.8")
    assert (j["ip"], j["country"], j["city"], j["isp"]) == ("8.8.8.8", "United States", "San Jose", "Google LLC")
    assert j["latitude"] == 37.3394 and j["longitude"] == -121.8950 and j["confidence"] == 0.93 and "approximate" in j["answer"]


def test_ip_geolocation_flags_a_country_disagreement(client, mock):
    ipwho(mock)
    ipapi_is(mock, country="Canada")
    j = ask(client, "/ip-geolocation", ip="8.8.8.8")
    assert j["confidence"] == 0.55 and "different countries" in j["note"]


def test_ip_geolocation_uses_the_second_database_when_the_first_is_down(client, mock):
    mock.get(IPWHO.format("8.8.8.8")).respond(503)
    ipapi_is(mock)
    j = ask(client, "/ip-geolocation", ip="8.8.8.8")
    assert j["source"] == "ipapi.is" and j["city"] == "Mountain View" and j["confidence"] == 0.85


def test_ip_geolocation_reads_an_ip_from_a_question(client, mock):
    ipwho(mock, "1.1.1.1", "Australia", "Brisbane")
    ipapi_is(mock, "Australia")
    assert ask(client, "/ip-geolocation", question="Where is the IP address 1.1.1.1 located?")["ip"] == "1.1.1.1"


@pytest.mark.parametrize("addr", ["192.168.1.1", "10.0.0.5", "127.0.0.1", "169.254.1.1", "::1", "fd00::1"])
def test_ip_geolocation_never_sends_a_non_public_address_upstream(client, mock, addr):
    j = ask(client, "/ip-geolocation", ip=addr)
    assert j["outcome"] == "not_public" and j["country"] is None and "not sent" in j["answer"]
    assert not mock.calls


def test_ip_geolocation_both_down_is_unavailable(client, mock):
    mock.get(IPWHO.format("8.8.8.8")).respond(503)
    mock.get(IPAPI_IS).respond(503)
    j = ask(client, "/ip-geolocation", ip="8.8.8.8")
    assert j["outcome"] == "unavailable" and j["country"] is None


def test_parse_ip():
    assert str(ipgeo.parse_ip({"ip": "8.8.8.8"})) == "8.8.8.8"
    assert str(ipgeo.parse_ip({"question": "is 2001:4860:4860::8888 in the US?"})) == "2001:4860:4860::8888"
    assert ipgeo.parse_ip({"ip": "999.1.1.1"}) is None and ipgeo.parse_ip({"question": "where is google"}) is None


# ---- MACRO_ECONOMIC_INDICATOR_GENERAL ---------------------------------------------------------------------------------------
def wb(mock, country, code, value, year, name="United States", iso3="USA", label="Inflation, consumer prices (annual %)"):
    row = {"indicator": {"id": code, "value": label}, "country": {"id": country, "value": name}, "countryiso3code": iso3, "date": str(year), "value": value}
    mock.get(WB.format(country, code)).respond(200, json=[{"page": 1, "total": 1}, [row]])


def test_macro_latest_value_when_no_year(client, mock):
    wb(mock, "US", "FP.CPI.TOTL.ZG", 2.94952520485207, 2024)
    j = ask(client, "/macro-indicator", indicator="inflation", country="US")
    assert j["rate_pct"] == 2.9495 and j["year"] == 2024 and j["country"] == "United States" and "not a monthly print" in j["answer"]


def test_macro_specific_year_and_country_name(client, mock):
    wb(mock, "IN", "SL.UEM.TOTL.ZS", 4.822, 2022, "India", "IND", "Unemployment")
    j = ask(client, "/macro-indicator", indicator="unemployment rate", country="India", year="2022")
    assert j["rate_pct"] == 4.822 and j["year"] == 2022 and j["country_code"] == "IND"


def test_macro_reads_a_question(client, mock):
    wb(mock, "DE", "NY.GDP.MKTP.KD.ZG", -0.3, 2023, "Germany", "DEU", "GDP growth (annual %)")
    j = ask(client, "/macro-indicator", question="What was Germany's GDP growth in 2023?")
    assert j["rate_pct"] == -0.3 and j["indicator_code"] == "NY.GDP.MKTP.KD.ZG" and j["year"] == 2023


def test_macro_policy_rate_is_unsupported_not_a_substitute_statistic(client, mock):
    j = ask(client, "/macro-indicator", question="What is the current federal funds target range in the US?")
    assert j["rate_pct"] is None and j["outcome"] == "unsupported_indicator" and "policy rates" in j["answer"]
    assert not mock.calls


def test_macro_missing_value_is_no_data_not_zero(client, mock):
    mock.get(WB.format("US", "FP.CPI.TOTL.ZG")).respond(200, json=[{"page": 1}, [{"country": {"value": "United States"}, "date": "2030", "value": None}]])
    j = ask(client, "/macro-indicator", indicator="inflation", country="US", year="2030")
    assert j["rate_pct"] is None and j["outcome"] == "no_data"


def test_macro_invalid_country_is_not_found(client, mock):
    mock.get(WB.format("ZZ", "FP.CPI.TOTL.ZG")).respond(200, json=[{"message": [{"id": "120", "key": "Invalid value", "value": "The provided parameter value is not valid"}]}])
    j = ask(client, "/macro-indicator", indicator="inflation", country="ZZ")
    assert j["rate_pct"] is None and j["outcome"] == "not_found"


def test_macro_source_down_is_unavailable(client, mock):
    mock.get(WB.format("US", "FP.CPI.TOTL.ZG")).respond(503)
    assert ask(client, "/macro-indicator", indicator="inflation", country="US")["outcome"] == "unavailable"


def test_macro_parsers():
    assert macro.parse_country({"country": "UK"}) == "GB" and macro.parse_country({"country": "uae"}) == "AE" and macro.parse_country({"country": "DE"}) == "DE"
    assert macro.parse_country({"question": "CPI in Japan last year"}) == "JP"
    assert macro.parse_indicator({"indicator": "CPI year-over-year"})[0] == "FP.CPI.TOTL.ZG"
    assert macro.parse_indicator({"indicator": "youth unemployment"})[0] == "SL.UEM.1524.ZS"
    assert macro.parse_year({"question": "inflation in 2019"}) == 2019 and macro.parse_year({}) is None


# ---- WEATHER_FORECAST_GENERAL -----------------------------------------------------------------------------------------------
def geocode(mock, name="London", admin1="England", country="United Kingdom", lat=51.50853, lon=-0.12574):
    mock.get(OM_GEO).respond(200, json={"results": [{"name": name, "admin1": admin1, "country": country, "latitude": lat, "longitude": lon, "population": 8000000}]})


def om_forecast(mock, hours=24):
    times = [f"2026-11-28T{h % 24:02d}:00" for h in range(9, 9 + hours)]
    mock.get(OM_FC).respond(200, json={"hourly": {"time": times, "temperature_2m": [5.5 + (i % 10) / 2 for i in range(hours)],
                                                   "precipitation_probability": [100] * hours, "precipitation": [0.35] * hours, "weather_code": [3] * (hours - 1) + [63]}})


def test_forecast_reports_high_low_precip_and_worst_condition(client, mock):
    geocode(mock)
    om_forecast(mock)
    j = ask(client, "/weather-forecast", location="London", window_hours="24")
    assert j["temp_min_c"] == 5.5 and j["temp_max_c"] == 10.0 and j["precipitation_probability_pct"] == 100 and j["condition"] == "rain"
    assert j["precipitation_mm"] == 8.4 and j["window_hours"] == 24 and j["location"] == "London, England, United Kingdom" and "next 24 hours" in j["when"]
    assert mock.calls.last.request.url.params["forecast_hours"] == "24"


def test_forecast_window_phrase_does_not_leak_into_the_place_name(client, mock):
    geocode(mock, "Lisbon", "Lisbon", "Portugal", 38.7, -9.1)
    om_forecast(mock, 72)
    j = ask(client, "/weather-forecast", question="What is the forecast for Lisbon over the next 3 days?")
    assert j["window_hours"] == 72 and "Lisbon" in j["location"]
    assert mock.calls[0].request.url.params["name"] == "Lisbon"


def test_forecast_accepts_coordinates_without_geocoding(client, mock):
    om_forecast(mock, 12)
    j = ask(client, "/weather-forecast", latitude="40.7", longitude="-74.0", window_hours="12")
    assert j["outcome"] == "ok" and j["window_hours"] == 12 and j["latitude"] == 40.7


def test_forecast_unknown_place_is_soft(client, mock):
    mock.get(OM_GEO).respond(200, json={})
    j = ask(client, "/weather-forecast", location="Nowhereville")
    assert j["outcome"] == "location_not_resolved" and j["temp_max_c"] is None


def test_forecast_source_down_is_unavailable_never_invented(client, mock):
    geocode(mock)
    mock.get(OM_FC).respond(503)
    j = ask(client, "/weather-forecast", location="London")
    assert j["outcome"] == "unavailable" and j["temp_max_c"] is None


def test_forecast_parse_window():
    assert forecast.parse_window({"window_hours": "36"}) == 36 and forecast.parse_window({"window_hours": "9999"}) == 168
    assert forecast.parse_window({"question": "next 3 days"}) == 72 and forecast.parse_window({"question": "tomorrow in Rome"}) == 48
    assert forecast.parse_window({}) == 24


# ---- FINANCIAL_DATA_GENERAL -------------------------------------------------------------------------------------------------
def coinpaprika(mock, term, cid="eth-ethereum", name="Ethereum", symbol="ETH", cap=201968592517, vol=6817237166, price=1651.97):
    mock.get(CP_SEARCH, params={"q": term}).respond(200, json={"currencies": [
        {"id": "x-wrapped", "name": "Wrapped " + name, "symbol": "W" + symbol, "rank": 900, "is_active": True},
        {"id": cid, "name": name, "symbol": symbol, "rank": 2, "is_active": True}]})
    mock.get(CP_TICKER.format(cid)).respond(200, json={"id": cid, "name": name, "symbol": symbol, "rank": 2, "last_updated": "2026-11-28T09:02:06Z",
                                                        "quotes": {"USD": {"price": price, "volume_24h": vol, "market_cap": cap, "percent_change_24h": -4.46}}})


def nasdaq_summary(mock, t="AAPL"):
    mock.get(NASDAQ_SUMMARY.format(t), params={"assetclass": "stocks"}).respond(200, json={"data": {"summaryData": {
        "Sector": {"value": "Technology"}, "MarketCap": {"value": "5,210,368,534,280"}, "ShareVolume": {"value": "21,368,018.437203"},
        "FiftTwoWeekHighLow": {"value": "$360.83/$243.42"}, "AnnualizedDividend": {"value": "$1.08"}, "Yield": {"value": "0.3%"}}}, "status": {"rCode": 200}})


def test_financial_data_for_a_crypto_asset(client, mock):
    coinpaprika(mock, "ETH")
    j = ask(client, "/financial-data", asset="ETH")
    assert j["market_cap_usd"] == 201968592517 and j["volume_24h_usd"] == 6817237166 and j["asset"] == "Ethereum (ETH)" and j["asset_type"] == "crypto"
    assert j["metrics"]["rank"] == 2 and j["metrics"]["price_usd"] == 1651.97


def test_financial_data_prefers_the_exact_name_match_over_wrapped_tokens(client, mock):
    coinpaprika(mock, "Solana", "sol-solana", "Solana", "SOL", 42059802410, 1532933592, 70.99)
    assert ask(client, "/financial-data", asset="Solana")["asset"] == "Solana (SOL)"


def test_financial_data_for_an_equity_has_market_cap_but_never_invents_fundamentals(client, mock):
    nasdaq(mock, "AAPL", "358.54")
    nasdaq_summary(mock)
    j = ask(client, "/financial-data", question="What is Apple's P/E ratio and revenue growth this quarter?")
    assert j["asset_type"] == "equity" and j["market_cap_usd"] == 5210368534280 and j["volume_24h_usd"] is None
    assert "not published" in j["answer"] and "P/E" in j["answer"] and j["metrics"]["sector"] == "Technology"
    assert "pe_ratio" not in j["metrics"]


def test_financial_data_unknown_asset_is_not_found(client, mock):
    mock.get(CP_SEARCH).respond(200, json={"currencies": [{"id": "z", "name": "Zzzz Coin", "symbol": "ZZ", "rank": 5000, "is_active": True}]})
    j = ask(client, "/financial-data", asset="Notacoin")
    assert j["outcome"] == "not_found" and j["market_cap_usd"] is None


def test_financial_data_source_down_is_unavailable(client, mock):
    mock.get(CP_SEARCH).respond(503)
    j = ask(client, "/financial-data", asset="Bitcoin")
    assert j["outcome"] == "unavailable" and j["market_cap_usd"] is None


# ---- regressions found in review --------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name,ticker", [("Apple", "AAPL"), ("Intel", "INTC"), ("Visa", "V"), ("Tesla", "TSLA"), ("Ford", "F"), ("Nike", "NKE")])
def test_a_company_name_in_the_ticker_param_is_not_read_as_a_ticker(name, ticker):
    assert stocks.parse_ticker({"ticker": name}) == ticker


@pytest.mark.parametrize("text,code", [
    ("population growth rate", "SP.POP.GROW"), ("debt to GDP", "GC.DOD.TOTL.GD.ZS"), ("trade as % of GDP", "NE.TRD.GNFS.ZS"),
    ("current account % of GDP", "BN.CAB.XOKA.GD.ZS"), ("GDP deflator inflation", "NY.GDP.DEFL.KD.ZG"), ("inflation", "FP.CPI.TOTL.ZG"),
    ("GDP growth", "NY.GDP.MKTP.KD.ZG"), ("economic growth rate", "NY.GDP.MKTP.KD.ZG"), ("real interest rate", "FR.INR.RINR"),
    ("GDP per capita growth", "NY.GDP.PCAP.KD.ZG")])
def test_macro_picks_the_specific_indicator_not_the_generic_one(text, code):
    assert macro.parse_indicator({"indicator": text})[0] == code


def test_financial_data_bare_equity_ticker_is_not_captured_by_a_junk_tokenised_stock_coin(client, mock):
    mock.get(CP_SEARCH, params={"q": "AAPL"}).respond(200, json={"currencies": [
        {"id": "aapl-apple-robinhood-tokenized-stock", "name": "Apple (Robinhood tokenized stock)", "symbol": "AAPL", "rank": 5680, "is_active": True}]})
    nasdaq(mock, "AAPL", "358.54")
    nasdaq_summary(mock)
    j = ask(client, "/financial-data", asset="AAPL")
    assert j["asset_type"] == "equity" and j["market_cap_usd"] == 5210368534280


def test_financial_data_real_crypto_symbol_still_wins_when_it_is_also_ticker_shaped(client, mock):
    coinpaprika(mock, "ETH")
    j = ask(client, "/financial-data", asset="ETH")
    assert j["asset_type"] == "crypto" and j["asset"] == "Ethereum (ETH)"
