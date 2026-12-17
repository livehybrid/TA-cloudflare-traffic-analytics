"""Real-API canary: one input over one real zone, against api.cloudflare.com.

Catches Cloudflare drift the mock cannot (schema or limit changes, a revoked
token). Runs only in the non-gating live-real-api job, with CF_LIVE_CANARY=1
and the token in CF_API_TOKEN (read from 1Password there). The zone is the
first one the token can see, so no zone name lives in the repo.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request

import pytest

APP = "TA-cloudflare-traffic-analytics"
NS = f"/servicesNS/nobody/{APP}"
REST_ROOT = "ta_cloudflare_traffic_analytics"
TOKEN = os.environ.get("CF_API_TOKEN", "")

pytestmark = pytest.mark.skipif(os.environ.get("CF_LIVE_CANARY") != "1" or not TOKEN,
                                reason="CF_LIVE_CANARY!=1 or no CF_API_TOKEN: real-API canary skipped")


def _first_zone():
    req = urllib.request.Request("https://api.cloudflare.com/client/v4/zones?per_page=5",
                                 headers={"Authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=30) as r:
        zones = json.load(r).get("result") or []
    assert zones, "the token can see no zones"
    return zones[0]["name"].lower()


def test_live_real_one_zone_lands(splunk):
    zone = _first_zone()
    st, body = splunk.request("POST", f"{NS}/{REST_ROOT}_account", data={"name": "cflive", "api_token": TOKEN})
    assert st in (200, 201), f"account refused by the real verify endpoint: {st}"
    try:
        st, body = splunk.request("POST", f"{NS}/{REST_ROOT}_cloudflare_traffic", data={
            "name": "cflive", "account": "cflive", "zones": zone, "interval": "3600", "index": "main",
            "include_device": "1"})
        assert st in (200, 201), f"create input -> {st}: {body[:300]}"
        deadline = time.time() + 300
        rows = []
        while time.time() < deadline and not rows:
            rows = splunk.search('search index=main sourcetype="cloudflare:traffic:hourly" dimension=total '
                                 "| stats count by site", earliest="-8d", count=5)
            if not rows:
                time.sleep(15)
        assert rows, "no events from the real API within 5 minutes"
        assert {r["site"] for r in rows} == {zone}
        hits = splunk.search(f"search (index=_internal OR index=main) {TOKEN} | head 1", earliest="0", count=1)
        assert not hits, "the API token is in Splunk"
    finally:
        splunk.request("DELETE", f"{NS}/{REST_ROOT}_cloudflare_traffic/cflive")
        splunk.request("DELETE", f"{NS}/{REST_ROOT}_account/cflive")


def test_live_real_new_sets_land(splunk):
    """Request details, paths and availability for one real zone (Free plan has the adaptive dataset)."""
    zone = _first_zone()
    st, body = splunk.request("POST", f"{NS}/{REST_ROOT}_account", data={"name": "cflive2", "api_token": TOKEN})
    assert st in (200, 201), f"account refused by the real verify endpoint: {st}"
    try:
        st, body = splunk.request("POST", f"{NS}/{REST_ROOT}_cloudflare_traffic", data={
            "name": "cflive2", "account": "cflive2", "zones": zone, "interval": "3600", "index": "main",
            "include_totals": "0", "include_exact_dimensions": "0", "include_device": "0",
            "include_request_details": "1", "include_paths": "1", "include_availability": "1",
            "lookback_days": "1", "top_n_paths": "20"})
        assert st in (200, 201), f"create input -> {st}: {body[:300]}"
        want = {"cloudflare:traffic:dimensions", "cloudflare:traffic:paths", "cloudflare:availability"}
        deadline = time.time() + 300
        got = set()
        while time.time() < deadline and not want <= got:
            rows = splunk.search('search index=main sourcetype="cloudflare:*" source="cloudflare_traffic://cflive2" '
                                 "| stats count by sourcetype", earliest="-8d", count=10)
            got = {r["sourcetype"] for r in rows}
            if not want <= got:
                time.sleep(15)
        assert want <= got, f"sourcetypes landed: {sorted(got)}"
        hits = splunk.search(f"search (index=_internal OR index=main) {TOKEN} | head 1", earliest="0", count=1)
        assert not hits, "the API token is in Splunk"
    finally:
        splunk.request("DELETE", f"{NS}/{REST_ROOT}_cloudflare_traffic/cflive2")
        splunk.request("DELETE", f"{NS}/{REST_ROOT}_account/cflive2")
