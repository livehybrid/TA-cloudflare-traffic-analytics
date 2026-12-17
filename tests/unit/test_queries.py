"""No query may ask Cloudflare for client IPs, raw user agents, ASNs, query strings, fragments,
cookies or other per-visitor identifiers. Paths, hosts and referrers only in the sets that are
about them.

Two routes, neither through the modules' own lists of queries:
- every string constant in the query modules, found by parsing their source;
- every query the mock actually received during a run with every option on.
"""
import ast
import logging
import re
from pathlib import Path

import pytest

import cloudflare_collector as cc
import cloudflare_datasets as cd

BIN = Path(__file__).resolve().parents[2] / "package" / "bin"
MODULES = ["cloudflare_collector.py", "cloudflare_datasets.py"]
ALLOWED_USER_AGENT_PARTS = {"browser", "os"}  # userAgentBrowser and userAgentOS are families, not UA strings


def words(identifier):
    parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", identifier)
    return [p.lower() for p in parts]


def forbidden_in(identifier):
    w = words(identifier)
    if not w:
        return False
    if "ip" in w or "asn" in w or "cookie" in w or "cookies" in w or "fragment" in w or "session" in w:
        return True
    if "ray" in w or ("user" in w and "id" in w):
        return True
    if "query" in w and len(w) > 1:
        return True
    for i, x in enumerate(w[:-1]):
        if x == "user" and w[i + 1] == "agent":
            nxt = w[i + 2] if i + 2 < len(w) else ""
            if nxt not in ALLOWED_USER_AGENT_PARTS:
                return True
    return False


def forbidden_fields(text):
    names = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text)) - {"query"}
    return sorted(n for n in names if forbidden_in(n))


def _string_constants(path):
    tree = ast.parse(path.read_text())
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body and \
                isinstance(node.body[0], ast.Expr) and isinstance(getattr(node.body[0], "value", None), ast.Constant):
            docstrings.add(id(node.body[0].value))
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings]


CONSTANTS = [(m, s) for m in MODULES for s in _string_constants(BIN / m)]
GRAPHQL = [(m, s) for m, s in CONSTANTS if "{" in s and "}" in s]


def test_found_the_queries():
    # Positive control: the parse sees every query template the modules define.
    texts = {s for _, s in GRAPHQL}
    for mod in (cc, cd):
        for name in dir(mod):
            if name.startswith("Q_"):
                assert getattr(mod, name) in texts, name
    assert len(texts) >= 12


@pytest.mark.parametrize("module", MODULES)
def test_no_constant_names_a_forbidden_field(module):
    found = [s for m, s in CONSTANTS if m == module]
    assert found  # positive control
    assert {s[:80]: forbidden_fields(s) for s in found if forbidden_fields(s)} == {}


@pytest.mark.parametrize("field", ["clientRequestPath_x_clientIP", "clientIP", "clientIp", "userAgent",
                                   "clientRequestUserAgent", "clientASNDescription", "clientAsn",
                                   "clientRequestQuery", "queryString", "rayName", "sessionIdHash",
                                   "fraudUserId", "requestCookie", "urlFragment", "IPClass"])
def test_the_check_catches_forbidden_fields(field):
    # Positive control for the matcher itself.
    assert forbidden_fields("dimensions{%s}" % field) == [field]


@pytest.mark.parametrize("field", ["userAgentBrowser", "userAgentOS", "clientRequestPath", "refererHost",
                                   "countryName", "deviceType", "edgeResponseStatus", "clientSSLProtocol"])
def test_the_check_allows_the_fields_the_sets_need(field):
    assert forbidden_fields("dimensions{%s}" % field) == []


# ---- What the mock actually received ----
EVERYTHING = {"include_request_details": "1", "include_paths": "1", "include_path_host": "1",
              "include_rum_pageload": "1", "include_rum_referer_path": "1", "include_rum_performance": "1",
              "include_availability": "1"}


@pytest.fixture
def received(mock):
    out = []
    for g in ("hour", "15m", "day"):
        mock.reset()
        client = cc.CloudflareClient("cftokQUERIEStest0123456789abcdef", mock.base)
        cc.run_input(client, "cloudflare_traffic://q", "*", cc.Options.from_stanza(dict(EVERYTHING, granularity=g)),
                     _Null(), _Null().write, cc.Redactor(logging.getLogger("q"), "x"))
        out += [r["query"] for r in mock.requests() if r.get("query")]
    return out


class _Null:
    def get(self, key):
        return None

    def set(self, key, value):
        pass

    def write(self, events, sourcetype=None):
        pass


def test_every_query_sent_is_clean(received):
    assert len(received) > 20  # positive control: every set ran
    bad = {q[:80]: forbidden_fields(q) for q in received if forbidden_fields(q)}
    assert bad == {}


def test_path_host_and_referer_only_in_their_own_sets(received):
    for q in received:
        about_paths = "clientRequestPath" in q
        is_rum = "accounts(filter" in q
        if not about_paths and not is_rum:
            assert not re.search(r"Path|Host|referer", q), q[:200]
        if "clientRequestHTTPHost" in q:
            assert about_paths


# Cloudflare refuses a dataset query that asks for more than 30 fields ("number of fields can't be more
# than 30"): seen on .222 for rumWebVitalsEventsAdaptiveGroups in 1.1.1. Counted from the query text the
# mock received, by a parser of its own (not from the modules' field lists).
MAX_FIELDS = 30


def dataset_fields(query):
    """{dataset node: number of leaf fields selected under it} for every *Groups node in a query."""
    q = re.sub(r"\([^()]*(\([^()]*\)[^()]*)*\)", "", query)  # drop arguments, one level of nesting
    out = {}
    for m in re.finditer(r"(\w+Groups)\s*\{", q):
        depth, i = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(q[i], 0)
            i += 1
        body = q[m.end():i - 1]
        out[m.group(1)] = len(re.findall(r"\b\w+\b(?!\s*\{)", body))
    return out


def test_field_counter_counts():
    assert dataset_fields("{x{aGroups(limit:1, f:{a:1}){count sum{v w} dimensions{d}}}}") == {"aGroups": 4}


def test_no_dataset_query_asks_for_more_than_30_fields(received):
    counts = {}
    for q in received:
        for node, n in dataset_fields(q).items():
            counts[node] = max(counts.get(node, 0), n)
    assert cd.RUM_VITALS in counts and cd.RUM_PERFORMANCE in counts  # positive control: the RUM sets ran
    assert {k: v for k, v in counts.items() if v > MAX_FIELDS} == {}, counts
