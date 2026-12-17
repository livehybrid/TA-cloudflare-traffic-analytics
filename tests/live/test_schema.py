"""Every field the add-on queries exists in Cloudflare's live GraphQL schema.

Runs in the non-gating live-real-api job with CF_API_TOKEN. Two checks, by
two routes:
- introspection: each name in each query's dimensions, sum, avg and
  quantiles block is a field of the matching schema type;
- execution: every zone query runs for one hour on one real zone with no
  GraphQL error. Web Analytics queries are sent with the account the token can
  see (if any); a permission error is accepted, a field or argument error is not.
Prints no zone names, no data and never the token.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "package" / "bin"))

TOKEN = os.environ.get("CF_API_TOKEN", "")
API = "https://api.cloudflare.com/client/v4"
pytestmark = pytest.mark.skipif(os.environ.get("CF_LIVE_CANARY") != "1" or not TOKEN,
                                reason="CF_LIVE_CANARY!=1 or no CF_API_TOKEN: live schema check skipped")
VALIDATION = re.compile(r"cannot query field|unknown argument|unknown field|is not defined|unknown type|"
                        r"has no field|does not exist on type|expected type|"
                        # Cloudflare's per-dataset field limit: missed by 1.1.1's canary, refused on .222.
                        r"number of fields|can't be more than", re.I)


def call(path, body=None):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return json.load(e)


def _queries():
    import cloudflare_collector as cc
    import cloudflare_datasets as cd
    out = {"Q_SETTINGS": (cc.Q_SETTINGS, "zone"), "Q_HOURLY": (cc.Q_HOURLY, "zone"),
           "Q_DEVICE": (cc.Q_DEVICE, "zone"), "Q_ACCOUNT_SETTINGS": (cd.Q_ACCOUNT_SETTINGS, "account"),
           "Q_RUM_SITES": (cd.Q_RUM_SITES, "account")}
    for g in cd.GRANULARITY:
        for dim in cd.DETAIL_DIMENSIONS:
            out["detail:%s:%s" % (dim, g)] = (cd.detail_query(dim, g), "zone")
        out["paths:%s" % g] = (cd.paths_query(g, True), "zone")
        out["path_totals:%s" % g] = (cd.path_totals_query(g), "zone")
        for dim in cd.RUM_PAGELOAD_DIMENSIONS:
            out["rum_pageload:%s:%s" % (dim, g)] = (cd.rum_pageload_query(dim, g, True), "account")
        out["rum_pageload_totals:%s" % g] = (cd.rum_pageload_totals_query(g), "account")
        out["rum_performance:%s" % g] = (cd.rum_performance_query(g, True), "account")
        out["rum_vitals:%s" % g] = (cd.rum_vitals_query(g, True), "account")
    return out


QUERIES = _queries()


@pytest.fixture(scope="module")
def schema():
    q = "{__schema{types{name fields{name}}}}"
    data = call("/graphql", {"query": q})
    return {t["name"]: {f["name"] for f in (t.get("fields") or [])} for t in data["data"]["__schema"]["types"]}


TYPE_OF = {"httpRequests1hGroups": "ZoneHttpRequests1hGroups", "httpRequestsAdaptiveGroups": "ZoneHttpRequestsAdaptiveGroups",
           "rumPageloadEventsAdaptiveGroups": "AccountRumPageloadEventsAdaptiveGroups",
           "rumPerformanceEventsAdaptiveGroups": "AccountRumPerformanceEventsAdaptiveGroups",
           "rumWebVitalsEventsAdaptiveGroups": "AccountRumWebVitalsEventsAdaptiveGroups"}
BLOCKS = {"dimensions": "Dimensions", "sum": "Sum", "avg": "Avg", "quantiles": "Quantiles", "uniq": "Uniq"}


DATA_QUERIES = sorted(n for n, (q, _) in QUERIES.items() if any(k + "(" in q for k in (
    "httpRequests1hGroups", "httpRequestsAdaptiveGroups", "rumPageloadEventsAdaptiveGroups",
    "rumPerformanceEventsAdaptiveGroups", "rumWebVitalsEventsAdaptiveGroups")))


@pytest.mark.parametrize("name", DATA_QUERIES)
def test_fields_exist_by_introspection(schema, name):
    q, _ = QUERIES[name]
    node = next(n for n in TYPE_OF if n + "(" in q)
    base = TYPE_OF[node]
    missing = []
    for block, suffix in BLOCKS.items():
        m = re.search(r"\b%s\{([^{}]*)\}" % block, q)
        if not m:
            continue
        have = schema.get(base + suffix, set())
        missing += ["%s.%s" % (block, f) for f in m.group(1).split() if f not in have]
    assert missing == [], f"{name}: not in the schema: {missing}"


@pytest.fixture(scope="module")
def zone_tag():
    zones = call("/zones?per_page=1").get("result") or []
    assert zones, "the token can see no zones"
    return zones[0]["id"]


@pytest.fixture(scope="module")
def account_tag():
    # /accounts often lists nothing for a zone-scoped token; a zone's account.id is the real account then.
    accts = call("/accounts?per_page=1").get("result") or []
    if accts:
        return accts[0]["id"]
    zones = call("/zones?per_page=1").get("result") or []
    return ((zones[0].get("account") or {}).get("id") if zones else None) or "0" * 32


def test_web_analytics_discovery_runs_on_every_zone_account():
    # The multi-account discovery with the real token: every account of the token's zones is asked, and an
    # account that fails fails on permission, never on a field or argument. Prints counts only.
    import cloudflare_collector as cc
    client = cc.CloudflareClient(TOKEN, API)
    visible = client.zones()
    sites = sorted(visible)
    options = cc.Options.from_stanza({"include_rum_pageload": "1"})
    accounts, zone_account = cc.rum_accounts(client, sites, options)
    found, missing, reason = cc.discover_rum(client, sites, visible, options, None)  # no log: no names
    assert set(zone_account.values()) <= set(accounts)
    print("zones=%d zone_accounts=%d accounts_asked=%d sites_found=%d zones_without=%d reason=%s"
          % (len(sites), len(set(zone_account.values())), len(accounts), len(found), len(missing), bool(reason)))
    assert not [r for r in missing.values() if VALIDATION.search(r)], "a discovery query was refused as invalid"


@pytest.mark.parametrize("name", sorted(QUERIES))
def test_query_runs(zone_tag, account_tag, name):
    q, scope = QUERIES[name]
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=2)
    v = {"s": (end - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"), "e": end.strftime("%Y-%m-%dT%H:%M:%SZ")}
    if scope == "zone":
        v["z"] = zone_tag
    else:
        v.update(a=account_tag, t="0" * 32)
    v = {k: v[k] for k in v if "$" + k in q}  # only the variables the query declares
    errors = [e.get("message", "") for e in (call("/graphql", {"query": q, "variables": v}).get("errors") or [])]
    if scope == "zone":
        assert errors == [], f"{name}: {errors}"
    else:
        assert not [e for e in errors if VALIDATION.search(e)], f"{name}: {errors}"


def test_the_checks_catch_a_field_that_does_not_exist(schema, zone_tag):
    # Positive control for both routes: a made-up dimension is missing from the schema and refused by the API.
    q = """query($z:String!,$s:Time!,$e:Time!){viewer{zones(filter:{zoneTag:$z}){
      httpRequestsAdaptiveGroups(limit:1, filter:{datetime_geq:$s, datetime_lt:$e}){count dimensions{datetimeHour notARealField}}}}}"""
    assert "notARealField" not in schema["ZoneHttpRequestsAdaptiveGroupsDimensions"]
    assert "datetimeHour" in schema["ZoneHttpRequestsAdaptiveGroupsDimensions"]
    end = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=2)
    v = {"z": zone_tag, "s": (end - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "e": end.strftime("%Y-%m-%dT%H:%M:%SZ")}
    errors = [e.get("message", "") for e in (call("/graphql", {"query": q, "variables": v}).get("errors") or [])]
    assert errors, "the API accepted a field that does not exist"
