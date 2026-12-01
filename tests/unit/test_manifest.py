"""The Telegraph schema is a closed set: any unknown key is rejected at registration, so check it here."""
from pathlib import Path

import yaml

_DIR = Path(__file__).parents[2] / "telegraph"
# the manifest currently lives in vulnrank-fixed.yaml (vulnrank.yaml was removed from the working tree); accept either name
M = yaml.safe_load(next(p for p in (_DIR / "vulnrank-fixed.yaml", _DIR / "vulnrank.yaml") if p.exists()).read_text())

ROOT_KEYS = {"version", "kind", "id", "slug", "protocol", "name", "description", "base_url", "input_schema", "output_schema",
             "intent_mapping", "polling", "cache_ttl_sec", "rate_limit_per_sec", "circuit_threshold", "circuit_cooldown_seconds",
             "auth", "endpoints", "semantics", "docs", "limitations", "errors", "on_chain"}
ENDPOINT_KEYS = {"path", "external_path", "method", "description", "intents", "params", "endpoint_base_url", "content_type",
                 "multipart_fields", "param_map"}


# The seventeen intents added on 2026-11-21 (names from the Telegraph catalogue, catalog/intents.json in the bounties repo). The catalogue marked eight of
# seven of them onchain_ready=false at that date (no response format; TOKEN_TOTAL_SUPPLY_VERIFY_GENERAL: no decimals) and they are declared anyway, on the owner's call.
NEW_INTENTS = [
    "TEXT_CLASSIFICATION_GENERAL", "KEYWORD_EXTRACTION_GENERAL", "SEMANTIC_SIMILARITY_GENERAL", "ENTITY_EXTRACTION_GENERAL", "TEXT_SUMMARIZATION_GENERAL",
    "LLM_OUTPUT_EVALUATION_GENERAL", "AI_TEXT_DETECTION_GENERAL",
    "WALLET_BALANCE_CHECK_GENERAL", "TOKEN_TOTAL_SUPPLY_VERIFY_GENERAL", "TVL_LOOKUP_GENERAL", "CRYPTO_YIELD_RATE_GENERAL", "LIQUIDITY_DEPTH_VERIFY_GENERAL",
    "SMART_CONTRACT_AUDIT_GENERAL", "CONTENT_MODERATION_GENERAL", "PLAGIARISM_DETECTION_GENERAL", "EMAIL_SECURITY_GENERAL", "TRANSACTION_RISK_GENERAL"]


# Added 2026-11-28 from the epoch-69 leaderboard: the intents the network scores (FX rates, conversion, TLS certificate) plus CVE_LOOKUP_CVSS.
MARKET_INTENTS = ["FX_NOW_CAD", "FX_NOW_SEK", "FX_NOW_EUR", "CURRENCY_EXCHANGE_CONVERT", "SSL_VERIFICATION_CERT", "CVE_LOOKUP_CVSS"]
# Added later the same day, chosen from the per-intent scores in the miner registry: a keyless source exists and the best scores so far are low.
MORE_INTENTS = ["STORM_ALERT_GENERAL", "SPORTS_SCORE_GENERAL", "GAME_RESULT_GENERAL", "VALIDATOR_PERFORMANCE_VERIFY_GENERAL", "TOKEN_HOLDER_COUNT_GENERAL",
                "ACADEMIC_SEARCH_GENERAL"]
DATA_INTENTS = ["STOCK_PRICE_US_EQUITY", "IP_GEOLOCATION_GENERAL", "MACRO_ECONOMIC_INDICATOR_GENERAL", "WEATHER_FORECAST_GENERAL", "FINANCIAL_DATA_GENERAL"]


def test_closed_set_keys():
    assert set(M) <= ROOT_KEYS
    assert {"version", "kind", "id", "slug", "name", "base_url"} <= set(M)
    for e in M["endpoints"]:
        assert set(e) <= ENDPOINT_KEYS and e["description"] and e["intents"]
    assert set(M["semantics"]["signal_mapping"]) <= {"confidence_field", "label_field", "reason_field"}


def test_intent_is_canonical_and_consistent():
    assert M["semantics"]["supported_intents"] == [
        "VULNERABILITY_TRIAGE_GENERAL", "SECURITY_REVIEW_GENERAL", "CRYPTO_PRICE_USD", "WEATHER_CHECK_TEMPERATURE",
        "GAS_PRICE_GENERAL", "ONCHAIN_TX_LOOKUP_GENERAL", "DNS_RECORD_LOOKUP_GENERAL",
        "SANCTIONS_SCREENING_MATCH_GENERAL", "CORPORATE_REGISTRY_LOOKUP_GENERAL", "VENDOR_VERIFY_GENERAL", "REGULATORY_FILING_MONITOR_GENERAL",
        "CONTRACT_OBLIGATION_AUDIT_GENERAL", "SENTIMENT_ANALYSIS_GENERAL", "LANGUAGE_TRANSLATION_GENERAL", *NEW_INTENTS, *MARKET_INTENTS, *DATA_INTENTS, *MORE_INTENTS]
    assert all(set(e["intents"]) <= set(M["semantics"]["supported_intents"]) for e in M["endpoints"])
    assert set(M["intent_mapping"]) == set(M["semantics"]["supported_intents"])
    paths = {e["path"]: e for e in M["endpoints"]}
    for intent, m in M["intent_mapping"].items():            # every mapping points at a declared endpoint that serves that intent
        assert m["endpoint"] in paths and intent in paths[m["endpoint"]]["intents"]
        declared = {p["name"] for where in paths[m["endpoint"]]["params"].values() for grp in where.values() for p in grp}
        assert set(m["input"]) <= declared


def test_security_review_mapping_matches_intent_contract():
    m = M["intent_mapping"]["SECURITY_REVIEW_GENERAL"]
    # every field of the intent's response format must be mapped, or the node reports it `missing`
    assert set(m["output"]) == {"verdict", "vulnerability_count", "issues", "summary"} and m["output"]["verdict"]["path"] == "verdict"
    assert m["output"]["issues"]["path"] == "issues[]"
    assert "required" not in M["input_schema"]          # two endpoints with different request shapes


def test_kebab_slug_and_scored_field():
    import re
    assert re.match(r"^[a-z0-9]+(-[a-z0-9]+)*$", M["slug"])
    assert "cvss_base_score" in M["output_schema"]["properties"]
    assert M["intent_mapping"]["VULNERABILITY_TRIAGE_GENERAL"]["output"]["cvss_base_score"]["path"] == "cvss_base_score"


def test_no_secrets():
    import re
    assert "auth" not in M
    assert not re.search(r"api[_ -]?key|bearer|sk-ant|x-api-key|password|anthropic_api|secret\s*[:=]", str(M), re.I)   # keywords, keyless etc. are fine


def test_extra_intent_mappings_point_at_real_response_fields():
    graded = {"CRYPTO_PRICE_USD": ("price_usd",), "WEATHER_CHECK_TEMPERATURE": ("temperature_c",), "GAS_PRICE_GENERAL": ("gas_price_gwei",),
              "ONCHAIN_TX_LOOKUP_GENERAL": ("status", "block_number", "value_eth"), "DNS_RECORD_LOOKUP_GENERAL": ("has_record",),
              "SANCTIONS_SCREENING_MATCH_GENERAL": ("matched", "match_count", "highest_score"),
              "CORPORATE_REGISTRY_LOOKUP_GENERAL": ("legal_name", "registration_id", "active", "registered_address", "incorporated"),
              "VENDOR_VERIFY_GENERAL": ("valid", "registered_name", "verdict"), "REGULATORY_FILING_MONITOR_GENERAL": ("entity", "filing_count"),
              "CONTRACT_OBLIGATION_AUDIT_GENERAL": ("verdict",), "SENTIMENT_ANALYSIS_GENERAL": ("sentiment", "score"),
              "LANGUAGE_TRANSLATION_GENERAL": ("translation", "target_language", "source_language")}
    for intent, fields in graded.items():
        out = M["intent_mapping"][intent]["output"]
        assert all(f in out and out[f]["path"] == f for f in fields), intent
        assert all(f in M["output_schema"]["properties"] for f in fields), intent
    assert len({m["endpoint"] for m in M["intent_mapping"].values()}) == len(M["intent_mapping"])  # one endpoint per intent


def test_new_intents_are_distinct_declared_and_routed():
    from app.main import EXTRA_INTENTS, EXTRA_ROUTES
    assert len(NEW_INTENTS) == 17 == len(set(NEW_INTENTS)) and EXTRA_INTENTS == NEW_INTENTS
    paths = {e["path"]: e for e in M["endpoints"]}
    for route, intent in EXTRA_ROUTES:
        assert paths[route]["intents"] == [intent] and M["intent_mapping"][intent]["endpoint"] == route
        out = M["intent_mapping"][intent]["output"]
        assert out and all(v["path"].rstrip("[]") in M["output_schema"]["properties"] for v in out.values()), intent
        required = paths[route]["params"]["query"]["required"]
        assert required and all(p["name"] in M["input_schema"]["properties"] for p in required), intent
        assert set(M["intent_mapping"][intent]["input"]) >= {p["name"] for p in required}, intent


def test_market_intents_are_declared_routed_and_mapped():
    from app.main import MARKET_INTENTS as ROUTED, MARKET_ROUTES
    assert ROUTED == MARKET_INTENTS
    paths = {e["path"]: e for e in M["endpoints"]}
    graded = {"FX_NOW_CAD": "rate", "FX_NOW_SEK": "rate", "FX_NOW_EUR": "rate", "CURRENCY_EXCHANGE_CONVERT": "converted_amount",
              "SSL_VERIFICATION_CERT": "certificate_valid", "CVE_LOOKUP_CVSS": "cvss_score"}
    for route, intent in MARKET_ROUTES:
        assert paths[route]["intents"] == [intent] and M["intent_mapping"][intent]["endpoint"] == route
        out = M["intent_mapping"][intent]["output"]
        assert out[graded[intent]]["path"] == graded[intent]
        assert all(v["path"].rstrip("[]") in M["output_schema"]["properties"] for v in out.values()), intent
        required = paths[route]["params"]["query"]["required"]
        assert required and all(p["name"] in M["input_schema"]["properties"] for p in required), intent
        assert set(M["intent_mapping"][intent]["input"]) >= {p["name"] for p in required}, intent


def test_data_intents_are_declared_routed_and_mapped():
    from app.main import DATA_INTENTS as ROUTED, DATA_ROUTES
    assert ROUTED == DATA_INTENTS
    paths = {e["path"]: e for e in M["endpoints"]}
    # the field names are the catalogue's own `answer` names for each intent
    graded = {"STOCK_PRICE_US_EQUITY": {"price_usd"}, "IP_GEOLOCATION_GENERAL": {"ip", "country", "city", "latitude", "longitude", "isp"},
              "MACRO_ECONOMIC_INDICATOR_GENERAL": {"rate_pct"},
              "WEATHER_FORECAST_GENERAL": {"location", "when", "temp_max_c", "temp_min_c", "precipitation_probability_pct", "condition"},
              "FINANCIAL_DATA_GENERAL": {"asset", "market_cap_usd", "volume_24h_usd", "metrics", "as_of"}}
    for route, intent in DATA_ROUTES:
        assert paths[route]["intents"] == [intent] and M["intent_mapping"][intent]["endpoint"] == route
        out = M["intent_mapping"][intent]["output"]
        assert set(out) == graded[intent], intent
        assert all(v["path"].rstrip("[]") in M["output_schema"]["properties"] for v in out.values()), intent
        required = paths[route]["params"]["query"]["required"]
        assert required and all(p["name"] in M["input_schema"]["properties"] for p in required), intent
        assert set(M["intent_mapping"][intent]["input"]) >= {p["name"] for p in required}, intent


def test_more_intents_are_declared_routed_and_mapped():
    from app.main import MORE_INTENTS as ROUTED, MORE_ROUTES
    assert ROUTED == MORE_INTENTS
    paths = {e["path"]: e for e in M["endpoints"]}
    # the field names are the catalogue's own `answer` names for each intent
    graded = {"STORM_ALERT_GENERAL": {"location", "risk_score", "risk_level", "peak_gust_kmh", "precipitation_mm", "window"},
              "SPORTS_SCORE_GENERAL": {"home_team", "away_team", "home_score", "away_score", "status", "date"},
              "GAME_RESULT_GENERAL": {"winner", "home_team", "away_team", "home_score", "away_score", "date"},
              "VALIDATOR_PERFORMANCE_VERIFY_GENERAL": {"effective_balance"},
              "TOKEN_HOLDER_COUNT_GENERAL": {"token", "chain", "holders_count", "token_symbol"},
              "ACADEMIC_SEARCH_GENERAL": {"answer", "paper_titles", "dois", "total_matches", "brief"}}
    for route, intent in MORE_ROUTES:
        assert paths[route]["intents"] == [intent] and M["intent_mapping"][intent]["endpoint"] == route
        out = M["intent_mapping"][intent]["output"]
        assert set(out) == graded[intent], intent
        assert all(v["path"].rstrip("[]") in M["output_schema"]["properties"] for v in out.values()), intent
        required = paths[route]["params"]["query"]["required"]
        assert required and all(p["name"] in M["input_schema"]["properties"] for p in required), intent
        assert set(M["intent_mapping"][intent]["input"]) >= {p["name"] for p in required}, intent


def test_description_counts_match():
    n = len(M["semantics"]["supported_intents"])
    assert n == 48 and "Forty-eight" in M["description"] and "Forty-eight" in M["input_schema"]["description"]
