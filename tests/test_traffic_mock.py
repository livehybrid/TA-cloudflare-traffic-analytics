"""The add-on end to end on a real Splunk, against the mock Cloudflare (docker/mock).

What the add-on wrote is compared with what the mock says it served
(/_mock/served, /_mock/requests) and with splunkd's own endpoints
(configs/conf-*, storage/passwords, the KV store), never with anything the
add-on reports about itself.
"""
from __future__ import annotations

import json
import os
import time
import urllib.parse

import pytest

from conftest import APP, BROKEN_ZONE, GOOD_ZONES, INDEX, NS, REST_ROOT, mock_get, mock_served

_host = urllib.parse.urlparse(os.environ.get("SPLUNK_MGMT_URL", "https://127.0.0.1:8089")).hostname
pytestmark = pytest.mark.skipif(_host not in ("127.0.0.1", "localhost", "::1"),
                                reason="the mock runs beside the docker Splunk; a remote Splunk cannot reach it")

TOTAL_FIELDS = {"hour", "site", "basis", "sampled", "dimension", "value", "requests", "page_views",
                "unique_visitors", "bytes", "cached_requests", "cached_bytes", "threats", "encrypted_requests", "id"}
ACCOUNT_CONF = f"{NS}/configs/conf-{REST_ROOT}_account"
VERIFY = "/client/v4/user/tokens/verify"
ADDON_LOG = "source=*ta_cloudflare_traffic_analytics_cloudflare_traffic.log*"


@pytest.fixture(scope="module")
def landed(traffic):
    got, served = traffic.wait_landed()
    if not all(served[z] for z in GOOD_ZONES) or any(got.get(z) != served[z] for z in GOOD_ZONES):
        pytest.fail("events never matched what the mock served.\n"
                    + "\n".join(f"  {z}: served {len(served.get(z) or [])} hours, landed {len(got.get(z) or [])}"
                                for z in GOOD_ZONES)
                    + f"\nruns seen by the mock: {traffic.runs()}\nadd-on log:\n{traffic.addon_log()}")
    return got, served


# ---- Account ----
def test_account_token_is_stored_encrypted(splunk, traffic):
    conf = splunk.get_json(f"{ACCOUNT_CONF}/{traffic.account}")["entry"][0]["content"]
    assert conf.get("api_token") == "******", "the conf file holds something other than the mask"
    st, body = splunk.request("GET", f"{NS}/storage/passwords", params={"output_mode": "json", "count": "0"})
    assert st == 200
    realm = f"__REST_CREDENTIAL__#{APP}#configs/conf-{REST_ROOT}_account"
    stored = [e["content"]["clear_password"] for e in json.loads(body)["entry"] if e["content"].get("realm") == realm]
    assert any(traffic.token in p for p in stored), "the token is not in storage/passwords"


def test_account_save_verified_the_token_with_cloudflare(traffic):
    calls = [r for r in mock_get("/_mock/requests") if r["path"] == VERIFY]
    assert any(c["auth_ok"] for c in calls), f"no successful verify call: {calls}"


def test_invalid_token_is_refused_and_nothing_saved(splunk, traffic):
    name = "cfbad"
    bad = "notvalid0123456789abcdef"
    before = len([r for r in mock_get("/_mock/requests") if r["path"] == VERIFY and not r["auth_ok"]])
    st, body = splunk.request("POST", f"{NS}/{REST_ROOT}_account", data={"name": name, "api_token": bad})
    try:
        assert st >= 400, f"an invalid token was accepted: {st} {body[:300]}"
        assert "Invalid API Token" in body, body[:400]
        assert bad not in body
        st2, _ = splunk.request("GET", f"{ACCOUNT_CONF}/{name}", params={"output_mode": "json"})
        assert st2 == 404, "the refused account was written to the conf file"
        after = len([r for r in mock_get("/_mock/requests") if r["path"] == VERIFY and not r["auth_ok"]])
        assert after == before + 1, "the handler did not ask Cloudflare"
    finally:
        splunk.request("DELETE", f"{NS}/{REST_ROOT}_account/{name}")


# ---- Input and events ----
def test_input_created_with_its_fields(splunk, traffic):
    stanza = urllib.parse.quote("cloudflare_traffic://" + traffic.input, safe="")
    c = splunk.get_json(f"{NS}/configs/conf-inputs/{stanza}")["entry"][0]["content"]
    assert (c["account"], c["zones"], c["index"], str(c["interval"])) == (traffic.account, "*", INDEX, "30")
    assert str(c.get("include_device")) in ("1", "true")


def test_events_cover_exactly_the_hours_served(landed):
    got, served = landed
    for z in GOOD_ZONES:
        assert got[z] == served[z], z
    assert BROKEN_ZONE not in got


def test_every_zone_has_its_own_site(landed):
    got, _ = landed
    assert sorted(got) == sorted(GOOD_ZONES)


def test_no_hour_written_twice(splunk, traffic, landed):
    assert traffic.runs() >= 2, "the input has not run twice yet"
    rows = splunk.search(f'search index={INDEX} sourcetype="cloudflare:traffic:hourly" '
                         "| stats count by id | where count > 1", earliest="-10d", count=20)
    assert not rows, f"events written more than once: {rows[:5]}"


def test_device_events_are_sampled_and_match_the_mock(splunk, landed):
    rows = splunk.search(f'search index={INDEX} sourcetype="cloudflare:traffic:hourly" dimension=device '
                         "| stats values(sampled) as sampled values(basis) as basis by site hour",
                         earliest="-10d", count=0)
    for z in GOOD_ZONES:
        hours = sorted(r["hour"] for r in rows if r["site"] == z)
        assert hours == mock_served(z, "device"), z
    assert {r["sampled"] for r in rows} == {"true"} and {r["basis"] for r in rows} == {"adaptive"}


def test_sourcetype_fields_and_timestamp(splunk, landed):
    rows = splunk.search(f'search index={INDEX} sourcetype="cloudflare:traffic:hourly" dimension=total | head 20 '
                         "| table _raw sourcetype", earliest="-10d", count=20)
    assert rows
    for r in rows:
        assert r["sourcetype"] == "cloudflare:traffic:hourly"
        assert set(json.loads(r["_raw"])) == TOTAL_FIELDS
    # _time is the hour the counts are for (props.conf reads it from "hour").
    t = splunk.search(f'search index={INDEX} sourcetype="cloudflare:traffic:hourly" '
                      '| eval d=_time-strptime(hour."+0000", "%Y-%m-%dT%H:%M:%SZ%z") '
                      "| stats count as n count(eval(d!=0)) as off", earliest="-10d")
    assert int(t[0]["n"]) > 0 and int(t[0]["off"]) == 0, t


def test_no_json_field_called_source(splunk, landed):
    t = splunk.search(f'search index={INDEX} sourcetype="cloudflare:traffic:hourly" '
                      '| eval has_source=if(like(_raw, "%\\"source\\":%"), 1, 0), '
                      'has_site=if(like(_raw, "%\\"site\\":%"), 1, 0) '
                      "| stats sum(has_source) as source sum(has_site) as site", earliest="-10d")
    assert int(t[0]["site"]) > 0  # positive control: like() matches a field that is there
    assert int(t[0]["source"]) == 0


# ---- One failing zone ----
def test_erroring_zone_is_logged_and_does_not_block_the_others(splunk, traffic, landed):
    calls = [r for r in mock_get("/_mock/requests") if r.get("zone") == BROKEN_ZONE and r.get("kind") == "hourly"]
    assert calls, "the add-on never asked for the broken zone"
    deadline = time.time() + 120
    rows = []
    while time.time() < deadline:
        rows = splunk.search(f'search index=_internal {ADDON_LOG} "{BROKEN_ZONE}" failed', earliest="-1h", count=5)
        if rows:
            break
        time.sleep(10)
    assert rows, "no error logged for the broken zone:\n" + traffic.addon_log()


# ---- Checkpoints ----
def _checkpoint_rows(splunk):
    cols = [e["name"] for e in splunk.entries(f"{NS}/storage/collections/config")
            if e["name"].endswith("_checkpointer") and e.get("acl", {}).get("app") == APP]
    assert len(cols) == 1, f"expected one checkpointer collection, found {cols}"
    return splunk.get_json(f"{NS}/storage/collections/data/{cols[0]}")


def test_checkpoints_have_no_slash_and_match_the_last_hour_served(splunk, traffic, landed):
    keys = {r["_key"]: json.loads(r["state"]) for r in _checkpoint_rows(splunk)}
    assert keys, "no checkpoints in the KV store"
    assert all("/" not in k for k in keys), f"checkpoint keys contain '/': {sorted(keys)}"
    mine = {k: v for k, v in keys.items() if traffic.input in k}
    for z in GOOD_ZONES:
        match = [v for k, v in mine.items() if k.endswith(z)]
        assert match == [mock_served(z)[-1]], f"{z}: {match}"
    assert not [k for k in mine if k.endswith(BROKEN_ZONE)], "the failing zone was checkpointed"


# ---- The token ----
def test_token_never_reaches_any_index(splunk, traffic, landed):
    # Positive controls: the add-on sent the token, and the broken zone's error,
    # which echoes the Authorization header back, reached the add-on log.
    assert all(r["auth_ok"] for r in mock_get("/_mock/requests") if r["path"] != VERIFY)
    assert splunk.search(f'search index=_internal {ADDON_LOG} {BROKEN_ZONE} "authorised by"', earliest="-1h",
                         count=1), "the echoed error never reached the log:\n" + traffic.addon_log()
    hits = splunk.search(f"search (index=_internal OR index=cloudflare OR index=main) {traffic.token} "
                         "| head 5 | table index source", earliest="0", count=5)
    assert not hits, f"the API token is in Splunk: {hits}"
