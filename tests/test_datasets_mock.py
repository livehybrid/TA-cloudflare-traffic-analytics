"""The 1.1.0 data sets end to end on a real Splunk, against the mock Cloudflare.

Two inputs run side by side (tests/conftest.py):
- cfmock_all: saved with the 1.0.0 keys only, as an upgraded input would be;
- cfmock_full: every 1.1.0 set on and every 1.0.0 set off.
What landed is compared with what the mock says it served and was asked
(/_mock/served, /_mock/requests), and with splunkd's own endpoints.
"""
from __future__ import annotations

import json
import os
import urllib.parse

import pytest

from conftest import (GOOD_ZONES, INDEX, NEW_SOURCETYPES, NO_ADAPTIVE_ZONE, NS, REST_ROOT, RUM_ZONES, mock_get)

_host = urllib.parse.urlparse(os.environ.get("SPLUNK_MGMT_URL", "https://127.0.0.1:8089")).hostname
pytestmark = pytest.mark.skipif(_host not in ("127.0.0.1", "localhost", "::1"),
                                reason="the mock runs beside the docker Splunk; a remote Splunk cannot reach it")

# The secrets the mock plants in paths and referrer paths (docker/mock/mock_cloudflare.py PLANTED).
NO_SITE = "no Web Analytics site found for this zone (or no page loads in 7 days)"
PLANTED = ["4edgcmxy9m", "Qm9vbGVhbi1zZWNyZXQtdG9rZW4tZm9yLXRlc3Rp_x9", "abc123planted",
           "3f2b8c9e-1d4a-4b6f-9e2a-7c5d1e0f8a9b", "planted.person@example.com"]
NEW_KEYS = {"include_totals", "include_exact_dimensions", "include_request_details", "include_paths",
            "include_path_host", "include_rum_pageload", "include_rum_referer_path", "include_rum_performance",
            "include_availability", "granularity", "lookback_days", "top_n_paths", "path_include_regex",
            "path_exclude_regex", "rum_account_tag", "rum_site_tags"}


@pytest.fixture(scope="module")
def full(traffic, waited):
    return traffic.full_sourcetypes()


def _stanza(splunk, name):
    q = urllib.parse.quote("cloudflare_traffic://" + name, safe="")
    return splunk.get_json(f"{NS}/configs/conf-inputs/{q}")["entry"][0]["content"]


# ---- Each set lands when ticked, and not when unticked ----
@pytest.mark.parametrize("sourcetype", NEW_SOURCETYPES)
def test_each_ticked_set_lands(full, sourcetype):
    assert full.get(sourcetype, 0) > 0, f"{sourcetype} did not land: {full}"


def test_unticked_sets_do_not_land(splunk, traffic, full):
    assert "cloudflare:traffic:hourly" not in full, "the full input has the 1.0.0 sets off"
    rows = splunk.search(f'search index={INDEX} source="cloudflare_traffic://{traffic.input}" '
                         "| stats count by sourcetype", earliest="-10d", count=0)
    assert {r["sourcetype"] for r in rows} == {"cloudflare:traffic:hourly"}


# ---- Upgrade-style: an input with the 1.0.0 keys only ----
def test_the_upgrade_style_input_has_no_new_keys(splunk, traffic, waited):
    stanza = _stanza(splunk, traffic.input)
    assert stanza.get("zones") == "*"  # positive control: this is the stanza we made
    assert not (NEW_KEYS & {k for k, v in stanza.items() if v not in (None, "")}), stanza


def test_upgrade_style_input_keeps_the_1_0_0_schema(splunk, traffic, waited):
    rows = splunk.search(f'search index={INDEX} source="cloudflare_traffic://{traffic.input}" | head 200 '
                         "| table _raw", earliest="-10d", count=200)
    assert rows
    for r in rows:
        e = json.loads(r["_raw"])
        assert "hour" in e and "period_start" not in e and "dataset" not in e


# ---- Exactly what the mock served ----
def test_paths_cover_exactly_the_periods_served(splunk, traffic, full):
    served = {}
    for r in mock_get("/_mock/served"):
        if r["dataset"] == "adaptive" and "clientRequestPath" in r.get("dims", []):
            served.setdefault(r["zone"], set()).add(r["hour"])
    rows = splunk.search(f'search index={INDEX} source="cloudflare_traffic://{traffic.full}" '
                         'sourcetype="cloudflare:traffic:paths" | stats count by site period_start',
                         earliest="-10d", count=0)
    got = {}
    for r in rows:
        got.setdefault(r["site"], set()).add(r["period_start"])
    assert served and got == served
    assert NO_ADAPTIVE_ZONE not in got


def test_web_analytics_only_for_zones_with_a_site(splunk, traffic, full):
    rows = splunk.search(f'search index={INDEX} sourcetype="cloudflare:rum:*" | stats count by site',
                         earliest="-10d", count=0)
    assert sorted(r["site"] for r in rows) == sorted(RUM_ZONES)


def test_web_analytics_asked_each_site_in_its_own_account(splunk, traffic, full):
    # The mock's zones are split between two accounts; one refuses /rum/site_info/list, so its site is only
    # found from page loads. The truth comes from the mock (/_mock/rum_truth), which the add-on never reads.
    truth = mock_get("/_mock/rum_truth")
    rum = [r for r in mock_get("/_mock/requests") if r.get("kind") == "rum"]
    assert len({r["account"] for r in rum}) == 2, "both accounts' sites should have been asked"
    assert [(r["site_tag"], r["account"]) for r in rum if r["account"] != truth.get(r["site_tag"])] == []
    assert [r for r in mock_get("/_mock/requests") if r.get("kind") == "rum_sites"], "no page-load discovery"


def test_pageload_events_carry_the_page_host(splunk, traffic, full):
    # bravo's one site is loaded on two hosts in the mock; both must be there as hostname, never as host.
    rows = splunk.search(f'search index={INDEX} sourcetype="cloudflare:rum:pageload" site="bravo.example" | spath '
                         '| stats count by hostname', earliest="-10d", count=0)
    assert sorted(r["hostname"] for r in rows) == ["bravo.example", "www.bravo.example"]


def test_top_n_holds_and_other_is_there(splunk, traffic, full):
    rows = splunk.search(f'search index={INDEX} sourcetype="cloudflare:traffic:paths" path!="(other)" '
                         '| eval k=hostname.path | stats dc(k) as n by site period_start | stats max(n) as worst',
                         earliest="-10d")
    assert 0 < int(rows[0]["worst"]) <= 5  # the full input keeps the top 5 per period
    other = splunk.search(f'search index={INDEX} sourcetype="cloudflare:traffic:paths" path="(other)" | stats count',
                          earliest="-10d")
    assert int(other[0]["count"]) > 0


# ---- Privacy ----
@pytest.mark.parametrize("planted", PLANTED)
def test_no_planted_secret_is_stored(splunk, full, planted):
    hits = splunk.search(f'search index={INDEX} "{planted}" | head 3 | table sourcetype _raw', earliest="0", count=3)
    assert not hits, f"{planted} is in the index: {hits}"


def test_the_planted_paths_were_served_and_masked(splunk, full):
    # Positive control for the searches above: the mock served path rows and the masked forms landed.
    dims = {d for r in mock_get("/_mock/served") for d in r.get("dims", [])}
    assert {"clientRequestPath", "requestPath", "refererPath"} <= dims
    rows = splunk.search(f'search index={INDEX} sourcetype="cloudflare:traffic:paths" '
                         'path IN ("/claim/:id", "/reset/:id", "/x") | stats dc(path) as n', earliest="-10d")
    assert int(rows[0]["n"]) >= 1


# ---- Availability ----
def test_availability_shows_the_disabled_datasets(splunk, full):
    rows = splunk.search(f'search index={INDEX} sourcetype="cloudflare:availability" '
                         "| stats latest(available) as available latest(reason) as reason by site data_set",
                         earliest="-1d", count=0)
    by = {(r["site"], r["data_set"]): r for r in rows}
    assert by[(NO_ADAPTIVE_ZONE, "paths")]["available"] == "false"
    assert "not enabled" in by[(NO_ADAPTIVE_ZONE, "paths")]["reason"]
    assert by[("alpha.example", "paths")]["available"] == "true"
    assert by[("delta.example", "rum_pageload")]["available"] == "false"
    assert by[("delta.example", "rum_pageload")]["reason"] == NO_SITE


# ---- The input page's validator, through REST ----
@pytest.mark.parametrize("data,message", [
    ({"zones": NO_ADAPTIVE_ZONE, "include_paths": "1"},
     f"Per-path requests: not available for {NO_ADAPTIVE_ZONE} (not enabled on this plan)"),
    ({"zones": "alpha.example", "include_rum_pageload": "1", "rum_account_tag": "abc123"},
     "rum_account_tag: entry 1 is not a Cloudflare account id"),
    ({"zones": "alpha.example", "include_paths": "1", "path_include_regex": "("},
     "path_include_regex: not a valid regular expression"),
])
def test_validator_refuses_and_writes_nothing(splunk, traffic, data, message):
    name = "cfrefused"
    body = dict({"name": name, "account": traffic.account, "interval": "3600", "index": INDEX}, **data)
    st, text = splunk.request("POST", f"{NS}/{REST_ROOT}_cloudflare_traffic", data=body)
    try:
        assert st == 400 or st >= 400, f"accepted: {st} {text[:300]}"
        assert message in text, text[:600]
        q = urllib.parse.quote("cloudflare_traffic://" + name, safe="")
        st2, _ = splunk.request("GET", f"{NS}/configs/conf-inputs/{q}", params={"output_mode": "json"})
        assert st2 == 404, "the refused input was written"
    finally:
        splunk.request("DELETE", f"{NS}/{REST_ROOT}_cloudflare_traffic/{name}")


def test_validator_accepts_a_set_some_zone_provides(splunk, traffic):
    name = "cfaccepted"
    body = {"name": name, "account": traffic.account, "interval": "3600", "index": INDEX,
            "zones": f"alpha.example, {NO_ADAPTIVE_ZONE}", "include_paths": "1"}
    st, text = splunk.request("POST", f"{NS}/{REST_ROOT}_cloudflare_traffic", data=body)
    try:
        assert st in (200, 201), f"{st} {text[:400]}"
    finally:
        splunk.request("DELETE", f"{NS}/{REST_ROOT}_cloudflare_traffic/{name}")


@pytest.mark.parametrize("data", [
    # The field result from .222: account tag set, that account's site_info/list answers 403, and its page
    # loads hold one zone's site. Saved, not refused.
    {"zones": "bravo.example, delta.example, echo.example", "include_rum_pageload": "1",
     "include_rum_performance": "1", "include_availability": "1", "rum_account_tag": "e487e487e487e487e487e487e487e487"},
    # No Web Analytics site at all: a warning in the log, never a refusal.
    {"zones": "delta.example", "include_rum_pageload": "1"},
])
def test_validator_accepts_web_analytics_whatever_discovery_finds(splunk, traffic, data):
    name = "cfrumaccepted"
    body = dict({"name": name, "account": traffic.account, "interval": "3600", "index": INDEX},
                **data)
    st, text = splunk.request("POST", f"{NS}/{REST_ROOT}_cloudflare_traffic", data=body)
    try:
        assert st in (200, 201), f"{st} {text[:400]}"
    finally:
        splunk.request("DELETE", f"{NS}/{REST_ROOT}_cloudflare_traffic/{name}")


def test_full_input_ran_on_every_zone(splunk, traffic, full):
    asked = {r.get("zone") for r in mock_get("/_mock/requests") if r.get("kind") == "adaptive"}
    assert set(GOOD_ZONES) - {NO_ADAPTIVE_ZONE} <= asked
    assert NO_ADAPTIVE_ZONE not in asked
