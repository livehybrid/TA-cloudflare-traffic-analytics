"""Web Analytics across several Cloudflare accounts (#118 follow-up).

The mock (docker/mock/mock_cloudflare.py) splits the zones between two accounts.
ACCOUNT's /rum/site_info/list works; ACCOUNT_B's answers 403, so its site
(bravo) can only be found from its page loads. Which account a site really
belongs to is read from the mock's own RUM_SITES "_account" key, which the mock
never serves, and every assertion about accounts is made on the variables the
mock recorded for each GraphQL request, never on the collector's own mapping.
"""
import logging
from datetime import datetime, timedelta, timezone

import pytest

import cloudflare_collector as cc
from conftest import mock_cloudflare as mc
from test_run import Journal

TOKEN = "cftokRUMACCOUNTStest0123456789abcdef"
NOLIST = "cftoknolistRUMACCOUNTS0123456789abc"  # GET /accounts answers 0 results, as the real token does
INPUT = "cloudflare_traffic://multi"
OFF = {k: "0" for k in ("include_totals", "include_exact_dimensions", "include_device")}
S1, S2, S9 = (s["site_tag"] for s in mc.RUM_SITES)
TRUE_ACCOUNT = {s["site_tag"]: s["_account"] for s in mc.RUM_SITES}
TRUE_ZONE = {s["site_tag"]: s["_zone"] for s in mc.RUM_SITES}


@pytest.fixture
def logger():
    lg = logging.getLogger("tacf-rum-accounts")
    lg.setLevel(logging.DEBUG)
    records = []

    class Grab(logging.Handler):
        def emit(self, record):
            records.append(self.format(record))

    h = Grab(level=logging.DEBUG)
    lg.addHandler(h)
    lg.records = records
    yield lg
    lg.removeHandler(h)


def run(mock, stanza, token=TOKEN, logger=None, journal=None):
    journal = journal or Journal()
    client = cc.CloudflareClient(token, mock.base)
    log = cc.Redactor(logger or logging.getLogger("tacf-rum-accounts"), token)
    result = cc.run_input(client, INPUT, stanza.get("zones", "*"), cc.Options.from_stanza(dict(OFF, **stanza)),
                          journal, journal.write, log)
    return journal, result


def rum_requests(mock):
    return [r for r in mock.requests() if r.get("kind") == "rum"]


def landed(journal, sourcetype):
    return {e["site"] for e, st in zip(journal.events, journal.sourcetypes) if st == sourcetype}


# ---- The core guard: each zone's data is asked for in ITS account ----
@pytest.mark.parametrize("token", [TOKEN, NOLIST])
def test_every_rum_request_carries_the_account_of_its_site(mock, token):
    j, _ = run(mock, {"include_rum_pageload": "1", "include_rum_performance": "1"}, token=token)
    reqs = rum_requests(mock)
    assert {r["site_tag"] for r in reqs} == {S1, S2}  # both accounts' sites, and not the unmapped S9
    wrong = [(r["site_tag"], r["account"]) for r in reqs if r["account"] != TRUE_ACCOUNT[r["site_tag"]]]
    assert wrong == []
    assert {r["account"] for r in reqs} == {mc.ACCOUNT, mc.ACCOUNT_B}  # positive control: two accounts in play
    for st in ("cloudflare:rum:pageload", "cloudflare:rum:performance"):
        assert landed(j, st) == {"alpha.example", "bravo.example"}
    # Each site's events are filed under the zone the mock says it belongs to.
    for e, st in zip(j.events, j.sourcetypes):
        if st.startswith("cloudflare:rum:"):
            assert TRUE_ZONE[e["site_tag"]] == e["site"], e


def test_settings_are_read_once_per_account(mock):
    run(mock, {"include_rum_pageload": "1", "include_rum_performance": "1"})
    asked = [r["account"] for r in mock.requests() if r.get("kind") == "rum_settings"]
    assert sorted(asked) == sorted([mc.ACCOUNT, mc.ACCOUNT_B])


# ---- Discovery: site_info where allowed, page loads where it is refused ----
def test_site_info_refused_falls_back_to_page_loads(mock, logger):
    now = datetime.now(timezone.utc)
    run(mock, {"include_rum_pageload": "1"}, logger=logger)
    info = {r["account"]: r for r in mock.requests() if r["path"].endswith("/rum/site_info/list")}
    assert set(info) == {mc.ACCOUNT, mc.ACCOUNT_B}
    by_loads = [r for r in mock.requests() if r.get("kind") == "rum_sites"]
    assert {r["account"] for r in by_loads} == {mc.ACCOUNT_B}  # only where site_info was refused
    assert "siteTag" in by_loads[0]["query"] and "requestHost" in by_loads[0]["query"]
    starts = sorted(datetime.strptime(r["s"], mc.ISO).replace(tzinfo=timezone.utc) for r in by_loads)
    ends = sorted(datetime.strptime(r["e"], mc.ISO).replace(tzinfo=timezone.utc) for r in by_loads)
    assert timedelta(days=6, hours=23) < ends[-1] - starts[0] <= timedelta(days=7)
    assert now - ends[-1] < timedelta(minutes=5)
    assert [l for l in logger.records if mc.ACCOUNT_B in l and "finding sites from page loads" in l]


def test_page_load_discovery_stays_inside_not_older_than(mock, monkeypatch):
    # With 3 days kept, the mock refuses anything older: discovery must clamp its 7 days to fit.
    short = {k: dict(v, notOlderThan=3 * mc.DAY) for k, v in mc.RUM_SETTINGS.items()}
    monkeypatch.setattr(mc, "RUM_SETTINGS", short)
    j, _ = run(mock, {"include_rum_pageload": "1", "zones": "bravo.example"})
    by_loads = [r for r in mock.requests() if r.get("kind") == "rum_sites"]
    assert by_loads
    oldest = min(datetime.strptime(r["s"], mc.ISO).replace(tzinfo=timezone.utc) for r in by_loads)
    assert datetime.now(timezone.utc) - oldest <= timedelta(days=3)
    assert landed(j, "cloudflare:rum:pageload") == {"bravo.example"}


def test_a_site_on_several_hosts_is_one_site(mock):
    j, _ = run(mock, {"include_rum_pageload": "1", "zones": "bravo.example"})
    assert {r["site_tag"] for r in rum_requests(mock)} == {S2}
    ids = [e["id"] for e in j.events]
    assert ids and len(ids) == len(set(ids))


class _Rows:
    """A client whose page-load discovery returns fixed rows, for the host-to-zone choice."""

    def __init__(self, rows):
        self.rows = rows

    def graphql(self, query, variables, scope):
        return self.rows


def test_a_site_loaded_on_two_zones_goes_to_the_busier_one():
    rows = [{"count": 3, "dimensions": {"siteTag": "t1", "requestHost": "a.example"}},
            {"count": 9, "dimensions": {"siteTag": "t1", "requestHost": "www.b.example"}},
            {"count": 1, "dimensions": {"siteTag": "t2", "requestHost": "nowhere.example"}}]
    settings = {"rumPageloadEventsAdaptiveGroups": {"enabled": True, "maxDuration": 7 * 86400,
                                                    "notOlderThan": 7 * 86400}}
    got = cc._sites_from_pageloads(_Rows(rows), "acct", settings, {"a.example": "TA", "b.example": "TB"},
                                   datetime.now(timezone.utc))
    assert got == [("b.example", "t1")]


# ---- One failing account does not stop the other ----
def test_a_refused_account_does_not_stop_the_other(mock, monkeypatch, logger):
    monkeypatch.setattr(mc, "ACCOUNTS", (mc.ACCOUNT_B,))  # the token has no access to ACCOUNT at all
    j, _ = run(mock, {"include_rum_pageload": "1", "include_availability": "1", "include_totals": "1",
                      "zones": "alpha.example, bravo.example, delta.example"}, logger=logger)
    assert landed(j, "cloudflare:rum:pageload") == {"bravo.example"}
    assert landed(j, cc.SOURCETYPE) == {"alpha.example", "bravo.example", "delta.example"}
    av = {(e["site"], e["available"]): e["reason"] for e, st in zip(j.events, j.sourcetypes)
          if st == "cloudflare:availability" and e["data_set"] == "rum_pageload"}
    assert ("alpha.example", False) in av and mc.ACCOUNT in av[("alpha.example", False)]
    assert "Account Analytics" in av[("alpha.example", False)]
    assert ("bravo.example", True) in av
    # delta is in the working account and simply has no site: the other account's failure is not its reason.
    assert av[("delta.example", False)] == cc.NO_SITE
    assert [l for l in logger.records if mc.ACCOUNT in l and "could not be read" in l]


def test_zone_without_a_site_gets_the_no_site_reason(mock):
    j, _ = run(mock, {"include_rum_pageload": "1", "include_availability": "1", "zones": "delta.example"})
    reasons = {e["reason"] for e, st in zip(j.events, j.sourcetypes) if st == "cloudflare:availability"}
    assert reasons == {"no Web Analytics site found for this zone (or no page loads in 7 days)"}


# ---- rum_account_tag as a list, and explicit site tags ----
def test_account_tag_list_parsing():
    assert cc.parse_accounts("") == []
    assert cc.parse_accounts("ACC0acc0acc0acc0acc0acc0acc0acc0") == ["acc0acc0acc0acc0acc0acc0acc0acc0"]
    assert cc.parse_accounts(" a1, b2 a1,,c3 ") == ["a1", "b2", "c3"]


def test_listed_account_with_no_configured_zone_is_asked_too(mock, monkeypatch):
    # Zones carry no account.id here, so only the listed ids can find the sites.
    monkeypatch.setattr(mc, "ZONE_ACCOUNT", {z: "" for z in mc.ZONE_ACCOUNT})
    j, _ = run(mock, {"include_rum_pageload": "1", "rum_account_tag": "%s %s" % (mc.ACCOUNT, mc.ACCOUNT_B)},
               token=NOLIST)
    assert landed(j, "cloudflare:rum:pageload") == {"alpha.example", "bravo.example"}
    assert [r for r in rum_requests(mock) if r["account"] != TRUE_ACCOUNT[r["site_tag"]]] == []


def test_explicit_site_uses_its_zones_account_over_the_account_tag(mock):
    j, _ = run(mock, {"include_rum_pageload": "1", "zones": "bravo.example", "rum_account_tag": mc.ACCOUNT,
                      "rum_site_tags": "bravo.example=" + S2})
    reqs = rum_requests(mock)
    assert reqs and {r["account"] for r in reqs} == {mc.ACCOUNT_B}
    assert landed(j, "cloudflare:rum:pageload") == {"bravo.example"}


def test_bare_site_tag_uses_the_single_account_tag(mock):
    run(mock, {"include_rum_pageload": "1", "zones": "alpha.example", "rum_account_tag": mc.ACCOUNT_B,
               "rum_site_tags": S2})
    reqs = rum_requests(mock)
    assert reqs and {(r["site_tag"], r["account"]) for r in reqs} == {(S2, mc.ACCOUNT_B)}


@pytest.mark.parametrize("tags", ["", "%s,%s" % (mc.ACCOUNT, mc.ACCOUNT_B)])
def test_bare_site_tag_without_one_account_is_skipped_with_a_reason(mock, logger, tags):
    run(mock, {"include_rum_pageload": "1", "zones": "alpha.example", "rum_account_tag": tags,
               "rum_site_tags": S2}, logger=logger)
    assert rum_requests(mock) == []
    assert [l for l in logger.records if "rum_site_tags entry" in l and "skipped" in l]


# ---- Upgrade: the checkpoint keys are the 1.1.0 ones, per site tag ----
def test_rum_checkpoint_keys_unchanged_from_1_1_0(mock):
    j, _ = run(mock, {"include_rum_pageload": "1"})
    keys = sorted(k for k in j.state if "__rum__" in k)
    assert keys == ["cloudflare_traffic__multi__rum__%s__rumPageloadEventsAdaptiveGroups" % S1,
                    "cloudflare_traffic__multi__rum__%s__rumPageloadEventsAdaptiveGroups" % S2]


# ---- The save-time check across accounts ----
def check(mock, stanza, token=TOKEN):
    return cc.check_availability(cc.CloudflareClient(token, mock.base), stanza.get("zones"),
                                 cc.Options.from_stanza(stanza))


def test_check_accepts_a_zone_whose_site_is_in_the_other_account(mock):
    assert check(mock, {"zones": "bravo.example", "include_rum_pageload": "1"}) == []
    assert check(mock, {"zones": "bravo.example", "include_rum_performance": "1"}, token=NOLIST) == []


def test_check_names_the_refused_account(mock, monkeypatch):
    monkeypatch.setattr(mc, "ACCOUNTS", (mc.ACCOUNT,))
    msgs = check(mock, {"zones": "bravo.example", "include_rum_pageload": "1"})
    assert len(msgs) == 1 and mc.ACCOUNT_B in msgs[0] and "Account Analytics" in msgs[0]
    assert check(mock, {"zones": "alpha.example", "include_rum_pageload": "1"}) == []  # the other still passes


def test_rum_unticked_makes_no_account_calls_even_with_zone_accounts(mock):
    run(mock, {"include_totals": "1", "include_paths": "1"})
    assert not [r for r in mock.requests() if "/accounts" in r["path"] or r.get("kind", "").startswith("rum")]


# ---- Each account's own settings decide for its own sites ----
DISABLED = {k: dict(v, enabled=False) for k, v in mc.RUM_SETTINGS.items()}


def test_run_uses_the_settings_of_each_sites_account(mock, monkeypatch):
    monkeypatch.setattr(mc, "ACCOUNT_RUM_SETTINGS", {mc.ACCOUNT: DISABLED})
    j, _ = run(mock, {"include_rum_pageload": "1", "include_availability": "1",
                      "zones": "alpha.example, bravo.example"})
    assert landed(j, "cloudflare:rum:pageload") == {"bravo.example"}
    av = {e["site"]: e["available"] for e, st in zip(j.events, j.sourcetypes)
          if st == "cloudflare:availability" and e["data_set"] == "rum_pageload"}
    assert av == {"alpha.example": False, "bravo.example": True}


def test_check_uses_the_settings_of_each_zones_account(mock, monkeypatch):
    monkeypatch.setattr(mc, "ACCOUNT_RUM_SETTINGS", {mc.ACCOUNT: DISABLED})
    assert check(mock, {"zones": "alpha.example, bravo.example", "include_rum_pageload": "1"}) == []
    msgs = check(mock, {"zones": "alpha.example", "include_rum_pageload": "1"})
    assert msgs == ["Web Analytics page views: not available for alpha.example (not enabled on this plan)"]
    monkeypatch.setattr(mc, "ACCOUNT_RUM_SETTINGS", {mc.ACCOUNT_B: DISABLED})
    assert check(mock, {"zones": "alpha.example, bravo.example", "include_rum_pageload": "1"}) == []
    msgs = check(mock, {"zones": "bravo.example", "include_rum_pageload": "1"})
    # bravo's site can only be found from page loads, which this account's plan does not provide.
    assert msgs == ["Web Analytics page views: not available for bravo.example (Web Analytics not available for "
                    "account %s: rumPageloadEventsAdaptiveGroups not enabled on this plan)" % mc.ACCOUNT_B]
