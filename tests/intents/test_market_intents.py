"""FX rates, currency conversion, TLS certificate validity and CVE lookup (added 2026-11-28). Upstreams mocked, no network."""
import ssl

import httpx
import pytest
from fastapi.testclient import TestClient

from app.intents import fx, ssl_check
from app.main import MARKET_ROUTES, create_app
from tests.conftest import NVD, cvedb_url

FRANKFURTER = "https://api.frankfurter.dev/v1/latest"
ER_API = "https://open.er-api.com/v6/latest/{}"
BOC = "https://www.bankofcanada.ca/valet/observations/FXUSDCAD/json"


@pytest.fixture
def client(settings, mock):
    with TestClient(create_app(settings)) as c:
        yield c


def ask(client, route, **p):
    r = client.get(route, params=p)
    assert r.status_code == 200
    return r.json()


def frankfurter(mock, base, quote, rate):
    mock.get(FRANKFURTER, params={"base": base, "symbols": quote}).respond(200, json={"base": base, "date": "2026-11-27", "rates": {quote: rate}})


def er_api(mock, base, quote, rate):
    mock.get(ER_API.format(base)).respond(200, json={"result": "success", "time_last_update_utc": "Fri, 27 Nov 2026 00:02:31 +0000", "rates": {quote: rate}})


# the FX_NOW routes resolve an empty request to USD/<their currency> (the intent names it), so they are covered below
@pytest.mark.parametrize("route,intent", [r for r in MARKET_ROUTES if not r[0].startswith("/fx-now")])
def test_every_market_route_is_a_soft_200_without_input(client, mock, route, intent):
    mock.route(host="services.nvd.nist.gov").respond(404)
    j = ask(client, route)
    assert j["outcome"] != "ok" and j["answer"] and j["confidence"] == 0.0


# ---- FX_NOW_* ---------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("route,quote,value", [("/fx-now-cad", "CAD", 1.4245), ("/fx-now-sek", "SEK", 10.2291), ("/fx-now-eur", "EUR", 0.91266)])
def test_fx_now_defaults_to_usd_per_target_even_with_no_parameters(client, mock, route, quote, value):
    frankfurter(mock, "USD", quote, value)
    er_api(mock, "USD", quote, value * 1.001)
    mock.get(BOC).respond(200, json={"observations": [{"d": "2026-11-27", "FXUSDCAD": {"v": "1.4247"}}]})
    j = ask(client, route)
    assert j["outcome"] == "ok" and j["rate"] == value and j["pair"] == f"USD/{quote}" and j["confidence"] == 0.97
    assert j["inverse_rate"] == pytest.approx(1 / value, rel=1e-5)


def test_fx_now_honours_an_explicit_inverse_pair(client, mock):
    frankfurter(mock, "EUR", "USD", 1.0957)
    er_api(mock, "EUR", "USD", 1.0958)
    j = ask(client, "/fx-now-eur", currency="EUR/USD")
    assert j["pair"] == "EUR/USD" and j["rate"] == 1.0957


def test_fx_now_falls_back_to_the_second_source_with_lower_confidence(client, mock):
    mock.get(FRANKFURTER).respond(503)
    er_api(mock, "USD", "SEK", 10.23)
    j = ask(client, "/fx-now-sek", currency="SEK")
    assert j["outcome"] == "ok" and j["rate"] == 10.23 and j["confidence"] == 0.9 and "er-api" in j["source"]


def test_fx_now_reports_unavailable_never_a_rate_of_zero(client, mock):
    mock.get(FRANKFURTER).respond(503)
    mock.get(ER_API.format("USD")).respond(503)
    mock.get(BOC).respond(503)
    j = ask(client, "/fx-now-cad", currency="CAD")
    assert j["outcome"] == "unavailable" and j["rate"] is None


def test_fx_now_refuses_to_pick_between_sources_that_disagree(client, mock):
    frankfurter(mock, "USD", "SEK", 10.0)
    er_api(mock, "USD", "SEK", 11.0)
    j = ask(client, "/fx-now-sek", currency="SEK")
    assert j["outcome"] == "conflicting" and j["rate"] is None


def test_parse_pair_reads_pairs_and_questions():
    assert fx.parse_pair({"question": "What is the current USD/CAD mid-market rate?"}) == ("USD", "CAD")
    assert fx.parse_pair({"currency": "CAD/USD"}) == ("CAD", "USD")
    assert fx.parse_pair({"question": "euro to dollars rate"}, "EUR") == ("USD", "EUR") or fx.parse_pair({"question": "euro to dollars rate"}, "EUR") == ("EUR", "USD")
    assert fx.parse_pair({}, "SEK") == ("USD", "SEK") and fx.parse_pair({}) is None


# ---- CURRENCY_EXCHANGE_CONVERT ----------------------------------------------------------------------------------------------
def test_convert_multiplies_the_amount_by_the_rate(client, mock):
    frankfurter(mock, "USD", "EUR", 0.9)
    er_api(mock, "USD", "EUR", 0.9)
    j = ask(client, "/currency-convert", from_currency="USD", to_currency="EUR", amount="1,250.50")
    assert j["converted_amount"] == pytest.approx(1125.45) and j["rate"] == 0.9 and j["outcome"] == "ok"


def test_convert_reads_a_plain_question(client, mock):
    frankfurter(mock, "USD", "EUR", 0.9)
    er_api(mock, "USD", "EUR", 0.9)
    j = ask(client, "/currency-convert", question="What is 100 USD in EUR right now?")
    assert j["converted_amount"] == pytest.approx(90.0) and (j["from_currency"], j["to_currency"]) == ("USD", "EUR")


def test_convert_same_currency_needs_no_network(client):
    j = ask(client, "/currency-convert", from_currency="EUR", to_currency="EUR", amount="42")
    assert j["converted_amount"] == 42.0


def test_convert_needs_all_three_inputs(client):
    j = ask(client, "/currency-convert", from_currency="USD", amount="5")
    assert j["outcome"] == "incomplete_request" and j["converted_amount"] is None


# ---- SSL_VERIFICATION_CERT --------------------------------------------------------------------------------------------------
async def _resolve_public(host):
    return ["93.184.216.34"]


def _good_probe(host, ip, port, timeout):
    return {"cert": {"notBefore": "Jan  1 00:00:00 2026 GMT", "notAfter": "Jan  1 00:00:00 2099 GMT", "issuer": ((("organizationName", "Test CA"),),),
                     "subjectAltName": (("DNS", host),)}, "tls_version": "TLSv1.3"}


def _expired_probe(host, ip, port, timeout):
    e = ssl.SSLCertVerificationError(1, "certificate verify failed: certificate has expired")
    e.verify_code = 10
    raise e


@pytest.mark.asyncio
async def test_ssl_valid_certificate():
    j = await ssl_check.check({"host": "example.com"}, probe=_good_probe, resolver=_resolve_public)
    assert j["certificate_valid"] is True and j["issuer"] == "Test CA" and j["days_remaining"] > 365 and j["outcome"] == "ok"


@pytest.mark.asyncio
async def test_ssl_expired_certificate_is_false_not_unknown():
    j = await ssl_check.check({"question": "Is the SSL certificate for expired.example.com valid?"}, probe=_expired_probe, resolver=_resolve_public)
    assert j["certificate_valid"] is False and "expired" in j["answer"] and j["host"] == "expired.example.com"


@pytest.mark.asyncio
async def test_ssl_unreachable_host_is_unknown_not_invalid():
    def down(host, ip, port, timeout):
        raise ConnectionRefusedError()
    j = await ssl_check.check({"host": "example.com"}, probe=down, resolver=_resolve_public)
    assert j["certificate_valid"] is None and j["outcome"] == "unreachable"


@pytest.mark.asyncio
async def test_ssl_never_contacts_private_addresses():
    async def private(host):
        return ["10.0.0.5", "127.0.0.1"]
    called = []
    j = await ssl_check.check({"host": "internal.example.com"}, probe=lambda *a: called.append(a), resolver=private)
    assert j["outcome"] == "blocked" and j["certificate_valid"] is None and not called


@pytest.mark.asyncio
async def test_ssl_only_checks_standard_ports():
    j = await ssl_check.check({"host": "example.com:22"}, probe=_good_probe, resolver=_resolve_public)
    assert j["outcome"] == "port_not_allowed"


def test_parse_host_variants():
    assert ssl_check.parse_host({"host": "https://Example.com/path"}) == ("example.com", 443)
    assert ssl_check.parse_host({"host": "example.com:8443"}) == ("example.com", 8443)
    assert ssl_check.parse_host({"query": "Is the SSL certificate for example.com valid?"}) == ("example.com", 443)
    assert ssl_check.parse_host({}) == (None, 443)


# ---- CVE_LOOKUP_CVSS --------------------------------------------------------------------------------------------------------
def nvd_body(cve, score=10.0):
    return {"totalResults": 1, "vulnerabilities": [{"cve": {"id": cve, "published": "2021-12-10T10:15:09.143", "descriptions": [{"lang": "en", "value": "Log4j RCE."}],
            "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov", "cvssData": {"baseScore": score, "baseSeverity": "CRITICAL",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}]}, "references": []}}]}


def test_cve_lookup_returns_the_nvd_primary_score(client, mock):
    mock.get(NVD).respond(200, json=nvd_body("CVE-2021-44228"))
    j = ask(client, "/cve-lookup", cve_id="CVE-2021-44228")
    assert j["cvss_score"] == 10.0 and j["severity"] == "CRITICAL" and j["published"].startswith("2021-12-10") and j["description"] == "Log4j RCE."
    assert j["references"] and j["outcome"] == "ok"


def test_cve_lookup_reads_a_question(client, mock):
    mock.get(NVD).respond(200, json=nvd_body("CVE-2021-44228"))
    assert ask(client, "/cve-lookup", question="What is the CVSS score of CVE-2021-44228?")["cvss_score"] == 10.0


def test_cve_lookup_without_an_id_is_a_soft_answer(client):
    j = ask(client, "/cve-lookup", question="what is the worst bug this year")
    assert j["cvss_score"] is None and j["outcome"] == "no_cve_identified"


def test_cve_lookup_unknown_cve_gives_no_score(client, mock):
    mock.get(NVD).respond(200, json={"totalResults": 0, "vulnerabilities": []})
    mock.get(cvedb_url("CVE-2099-0001")).respond(404)
    j = ask(client, "/cve-lookup", cve_id="CVE-2099-0001")
    assert j["cvss_score"] is None and j["outcome"] in ("not_found", "unavailable")
