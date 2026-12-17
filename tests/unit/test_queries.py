"""AGGREGATE ONLY: no query may ask Cloudflare for paths, hosts, query strings,
referrers, IP addresses, user agents or ASNs.

The queries are found by parsing the collector's source for every string that
is a GraphQL query (it selects viewer{...}), not through the module's own list of
queries, so a new query cannot escape the check by not being listed.
"""
import ast
import re
from pathlib import Path

import pytest

import cloudflare_collector as cc

FORBIDDEN = ("path", "host", "querystring", "requestquery", "referer", "referrer", "clientip", "ipclass",
             "useragent", "uastring", "asn")
SOURCE = (Path(__file__).resolve().parents[2] / "package" / "bin" / "cloudflare_collector.py").read_text()


def _queries():
    found = []
    for node in ast.walk(ast.parse(SOURCE)):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and "viewer{" in node.value.replace(" ", ""):
            found.append(node.value)
    return found


QUERIES = _queries()


def forbidden_fields(query):
    # Field and argument names; "query" the GraphQL keyword is not a field.
    names = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", query)) - {"query"}
    return sorted(n for n in names if any(f in n.lower() for f in FORBIDDEN))


def test_found_every_query():
    # Positive control: the parse finds the three queries the collector sends.
    assert len(QUERIES) == 3
    assert {cc.Q_SETTINGS, cc.Q_HOURLY, cc.Q_DEVICE} == set(QUERIES)


@pytest.mark.parametrize("query", QUERIES, ids=lambda q: re.search(r"(httpRequests\w+|settings)", q).group(1))
def test_queries_ask_for_no_visitor_or_request_detail(query):
    assert forbidden_fields(query) == []


@pytest.mark.parametrize("field", ["clientRequestPath", "clientRequestHTTPHost", "clientRequestQuery",
                                   "clientRefererHost", "clientIP", "userAgent", "clientASNDescription",
                                   "clientRequestReferer"])
def test_the_check_catches_forbidden_fields(field):
    # Positive control for the matcher itself.
    assert forbidden_fields("query{viewer{zones{httpRequestsAdaptiveGroups{dimensions{%s}}}}}" % field) == [field]


ALLOWED = {"hour", "site", "basis", "sampled", "dimension", "value", "requests", "page_views", "unique_visitors",
           "bytes", "cached_requests", "cached_bytes", "threats", "encrypted_requests", "visits", "id"}


def test_events_carry_only_the_shared_schema(mock):
    from test_events import DEVICE_ROWS, GROUP
    evs = cc.hourly_events("a.example", [GROUP]) + cc.device_events("a.example", DEVICE_ROWS)
    assert {k for e in evs for k in e} <= ALLOWED
    assert not any("source" in e for e in evs)  # would collide with Splunk's own source
