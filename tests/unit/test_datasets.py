"""The 1.1.0 data sets against the mock: tick-boxes, plan awareness, granularity, paths,
Web Analytics discovery and isolation, availability, and the planted secrets.

What was written is compared with the mock's own record of what it was asked
and what it served (/_mock/requests, /_mock/served), never with the add-on's
account of itself.
"""
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest

import cloudflare_collector as cc
import cloudflare_datasets as cd
from test_run import Journal

TOKEN = "cftokDATASETStestTOKEN0123456789abc"
NOACCT = "cftoknoacctDATASETS0123456789abcdef"
INPUT = "cloudflare_traffic://full"
SETS = {
    "include_totals": "cloudflare:traffic:hourly", "include_exact_dimensions": "cloudflare:traffic:hourly",
    "include_device": "cloudflare:traffic:hourly", "include_request_details": "cloudflare:traffic:dimensions",
    "include_paths": "cloudflare:traffic:paths", "include_rum_pageload": "cloudflare:rum:pageload",
    "include_rum_performance": "cloudflare:rum:performance",
}
ALL_OFF = {k: "0" for k in SETS}
PLANTED = ["4edgcmxy9m", "Qm9vbGVhbi1zZWNyZXQtdG9rZW4tZm9yLXRlc3Rp_x9", "token=abc123planted", "abc123planted",
           "3f2b8c9e-1d4a-4b6f-9e2a-7c5d1e0f8a9b", "planted.person@example.com", "#frag"]


@pytest.fixture
def logger():
    lg = logging.getLogger("tacf-datasets-test")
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


def run(mock, stanza, token=TOKEN, journal=None, logger=None, now=None):
    journal = journal or Journal()
    client = cc.CloudflareClient(token, mock.base)
    log = cc.Redactor(logger or logging.getLogger("tacf-datasets-test"), token)
    result = cc.run_input(client, INPUT, stanza.get("zones", "*"), cc.Options.from_stanza(stanza), journal,
                          journal.write, log, now=now)
    return journal, result


def written(journal, sourcetype=None):
    return [e for e, st in zip(journal.events, journal.sourcetypes) if sourcetype in (None, st)]


# ---- Each tick-box alone writes its own sourcetype and nothing else ----
@pytest.mark.parametrize("flag", sorted(SETS))
def test_each_set_alone(mock, flag):
    j, _ = run(mock, dict(ALL_OFF, **{flag: "1"}))
    assert written(j), "%s wrote nothing" % flag
    assert set(j.sourcetypes) == {SETS[flag]}
    if flag == "include_totals":
        assert {e["dimension"] for e in j.events} == {"total"}
    if flag == "include_exact_dimensions":
        assert {e["dimension"] for e in j.events} == {"country", "status", "browser"}
    if flag == "include_device":
        assert {e["dimension"] for e in j.events} == {"device"}


def test_everything_off_asks_cloudflare_for_no_data(mock):
    j, _ = run(mock, ALL_OFF)
    assert j.events == []
    assert not [r for r in mock.requests() if r.get("kind") in ("hourly", "device", "adaptive", "rum")]


def test_rum_unticked_never_calls_the_account_api(mock):
    run(mock, dict(ALL_OFF, include_paths="1"))
    assert not [r for r in mock.requests() if "/accounts" in r["path"]]


# ---- Common fields of the new sourcetypes ----
NEW_COMMON = {"site", "period_start", "granularity", "dataset", "sampled", "id"}


def test_new_events_carry_the_common_fields_and_no_source(mock):
    j, _ = run(mock, dict(ALL_OFF, include_request_details="1", include_paths="1", include_rum_pageload="1",
                          include_rum_performance="1", include_availability="1"))
    new = [e for e, st in zip(j.events, j.sourcetypes) if st != cc.SOURCETYPE]
    assert {st for st in j.sourcetypes} == {"cloudflare:traffic:dimensions", "cloudflare:traffic:paths",
                                            "cloudflare:rum:pageload", "cloudflare:rum:performance",
                                            "cloudflare:availability"}
    for e in new:
        assert NEW_COMMON <= set(e), e
        assert "source" not in e
        assert cc.event_json(e).startswith('{"period_start":"')
    assert len({e["id"] for e in new}) == len(new)


# ---- Plan aware ----
def test_unavailable_dataset_is_skipped_with_one_info_line(mock, logger):
    j, _ = run(mock, dict(ALL_OFF, include_device="1", include_paths="1", zones="echo.example, alpha.example"),
               logger=logger)
    assert {e["site"] for e in j.events} == {"alpha.example"}
    assert not [r for r in mock.requests() if r.get("zone") == "echo.example" and r.get("kind") in ("device", "adaptive")]
    lines = [l for l in logger.records if "echo.example" in l and "skipped" in l]
    assert len(lines) == 2, lines  # device and paths, one line each


def test_availability_events_show_what_each_plan_provides(mock):
    j, _ = run(mock, dict(ALL_OFF, include_totals="1", include_paths="1", include_availability="1",
                          zones="echo.example, alpha.example"))
    av = written(j, "cloudflare:availability")
    by = {(e["site"], e["data_set"]): e for e in av}
    assert by[("echo.example", "paths")]["available"] is False
    assert "not enabled" in by[("echo.example", "paths")]["reason"]
    assert by[("alpha.example", "paths")]["available"] is True
    assert by[("alpha.example", "totals")]["max_duration"] == 3 * 86400
    assert all(e["dataset"] == "availability" for e in av)


# ---- Granularity and lookback ----
@pytest.mark.parametrize("granularity,seconds,dim", [("hour", 3600, "datetimeHour"),
                                                      ("15m", 900, "datetimeFifteenMinutes"),
                                                      ("day", 86400, "date")])
def test_granularity(mock, granularity, seconds, dim):
    j, _ = run(mock, dict(ALL_OFF, include_request_details="1", granularity=granularity, lookback_days="3",
                          zones="bravo.example"))
    asked = [r for r in mock.requests() if r.get("kind") == "adaptive"]
    assert asked and all(dim in r["query"] for r in asked)
    # Every window starts and ends on a period boundary, so no period is cut or asked twice.
    for r in asked:
        for t in (r["s"], r["e"]):
            assert int(cc.parse_iso(t).timestamp()) % seconds == 0, (granularity, t)
    periods = sorted({e["period_start"] for e in j.events})
    assert periods
    for p in periods:
        assert int(cd.datetime.strptime(p, cd.ISO).replace(tzinfo=timezone.utc).timestamp()) % seconds == 0
    assert all(e["granularity"] == granularity for e in j.events)
    served = sorted({r["hour"] for r in mock.served("bravo.example", "adaptive")})
    assert periods == served


def test_lookback_is_clamped_to_not_older_than(mock):
    # bravo's adaptive notOlderThan is 3 days; a 30 day lookback must not ask for older data.
    run(mock, dict(ALL_OFF, include_request_details="1", lookback_days="30", zones="bravo.example"))
    now = datetime.now(timezone.utc)
    starts = [cc.parse_iso(r["s"]) for r in mock.requests() if r.get("kind") == "adaptive"]
    assert starts and min(starts) >= now - timedelta(days=3, minutes=1)


def test_second_run_writes_nothing_new(mock):
    stanza = dict(ALL_OFF, include_paths="1", include_rum_pageload="1", zones="alpha.example")
    j, _ = run(mock, stanza)
    first = len(j.events)
    mock.reset()
    run(mock, stanza, journal=j)
    assert len(j.events) == first
    assert mock.served() == []


# ---- Paths ----
def test_paths_top_n_with_other_and_totals_kept(mock):
    j, _ = run(mock, dict(ALL_OFF, include_paths="1", top_n_paths="3", zones="delta.example"))
    ev = written(j, "cloudflare:traffic:paths")
    by_period = {}
    for e in ev:
        by_period.setdefault(e["period_start"], []).append(e)
    for period, rows in by_period.items():
        named = [r for r in rows if r["path"] != "(other)"]
        assert len(named) <= 3
        assert [r for r in rows if r["path"] == "(other)"], period
    assert all(set(e) >= {"requests", "visits", "bytes", "status_2xx", "status_4xx", "status_5xx"} for e in ev)


def test_paths_never_store_a_planted_secret(mock):
    j, _ = run(mock, dict(ALL_OFF, include_paths="1", include_path_host="1", include_rum_pageload="1",
                          include_rum_referer_path="1", include_rum_performance="1", top_n_paths="50"))
    raw = json.dumps(j.events)
    # Positive control: the mock really served rows by path, referrer path and RUM path.
    dims = {d for r in mock.served() for d in r.get("dims", [])}
    assert {"clientRequestPath", "requestPath", "refererPath"} <= dims
    for p in PLANTED:
        assert p not in raw, p
    paths = {e.get("path") for e in j.events if e.get("path")} | {e.get("value") for e in j.events
                                                                  if e.get("dimension") in ("path", "referer")}
    assert "/claim/:id" in paths and "/reset/:id" in paths and "/x" in paths
    assert "/sky/whats-flying-over-my-house" in paths


def test_user_regex_narrows_and_cannot_readmit(mock):
    j, _ = run(mock, dict(ALL_OFF, include_paths="1", zones="alpha.example", top_n_paths="50",
                          path_include_regex="claim|4edgcmxy9m|^/sky/"))
    named = {e["path"] for e in written(j) if e["path"] != "(other)"}
    assert named == {"/claim/:id", "/sky/whats-flying-over-my-house"}
    assert "4edgcmxy9m" not in json.dumps(j.events)


def test_exclude_regex_moves_paths_to_other(mock):
    j, _ = run(mock, dict(ALL_OFF, include_paths="1", zones="alpha.example", top_n_paths="50",
                          path_exclude_regex="^/shop/"))
    assert "/shop/cart" not in {e["path"] for e in written(j)}
    assert [e for e in written(j) if e["path"] == "(other)"]


def test_hostname_only_when_ticked(mock):
    j, _ = run(mock, dict(ALL_OFF, include_paths="1", zones="alpha.example"))
    assert not [e for e in j.events if "hostname" in e]
    assert not [r for r in mock.requests() if "clientRequestHTTPHost" in r.get("query", "")]
    mock.reset()
    j, _ = run(mock, dict(ALL_OFF, include_paths="1", include_path_host="1", zones="alpha.example"))
    assert {e["hostname"] for e in j.events if e["path"] != "(other)"} == {"alpha.example", "www.alpha.example"}
    assert not [e for e in j.events if "host" in e]  # would collide with Splunk's own host field


# ---- Web Analytics ----
def test_rum_sites_map_to_zones_by_tag_and_by_host():
    sites = [{"site_tag": "t1", "host": "a.example", "ruleset": {"zone_tag": "TA"}},
             {"site_tag": "t2", "host": "www.b.example", "ruleset": {}},
             {"site_tag": "t3", "host": "blog.sub.b.example"},
             {"site_tag": "t4", "host": "elsewhere.example"}]
    zones = {"a.example": "TA", "b.example": "TB", "sub.b.example": "TS"}
    assert cd.map_rum_sites(sites, zones) == [("a.example", "t1", "a.example"),
                                              ("b.example", "t2", "www.b.example"),
                                              ("sub.b.example", "t3", "blog.sub.b.example")]


def test_rum_discovered_sites_land_per_zone(mock):
    j, _ = run(mock, dict(ALL_OFF, include_rum_pageload="1"))
    ev = written(j, "cloudflare:rum:pageload")
    assert {e["site"] for e in ev} == {"alpha.example", "bravo.example"}
    assert {e["dimension"] for e in ev} == {"path", "referer", "country", "browser", "os", "device"}
    asked = {r["site_tag"] for r in mock.requests() if r.get("kind") == "rum"}
    assert asked == {"s1t1s1t1s1t1s1t1s1t1s1t1s1t1s1t1", "s2t2s2t2s2t2s2t2s2t2s2t2s2t2s2t2"}


def test_rum_referer_is_host_unless_path_ticked(mock):
    j, _ = run(mock, dict(ALL_OFF, include_rum_pageload="1", zones="alpha.example"))
    refs = {e["value"] for e in j.events if e["dimension"] == "referer"} - {"(other)"}
    assert refs == {"(direct)", "www.google.com", "news.example.org"}
    assert not [r for r in mock.requests() if "refererPath" in r.get("query", "")]


def test_rum_performance_and_vitals(mock):
    j, _ = run(mock, dict(ALL_OFF, include_rum_performance="1", zones="alpha.example"))
    ev = written(j, "cloudflare:rum:performance")
    perf = [e for e in ev if e["dataset"] == "rum_performance"]
    vit = [e for e in ev if e["dataset"] == "rum_web_vitals"]
    assert perf and vit
    assert {"(all)"} < {e["path"] for e in perf}
    v = next(e for e in vit if e["path"] == "(all)")
    assert {"largestContentfulPaintP75", "interactionToNextPaintP75", "cumulativeLayoutShiftP75", "lcpGood",
            "lcpPoor", "inpNeedsImprovement", "clsTotal"} <= set(v)
    p = next(e for e in perf if e["path"] == "(all)")
    assert {"pageLoadTimeP75", "dnsTimeP75", "avg_pageLoadTime"} <= set(p)


def test_rum_without_account_access_is_isolated_from_the_zone_sets(mock, logger):
    j, (done, failed) = run(mock, dict(ALL_OFF, include_totals="1", include_rum_pageload="1",
                                       include_availability="1", zones="alpha.example"), token=NOACCT,
                            logger=logger)
    assert written(j, cc.SOURCETYPE), "the zone set must still land"
    assert not written(j, "cloudflare:rum:pageload")
    av = [e for e in written(j, "cloudflare:availability") if e["data_set"] == "rum_pageload"]
    assert av and av[0]["available"] is False and "Account Analytics" in av[0]["reason"]
    assert [l for l in logger.records if "Web Analytics could not be read for account" in l and "Account Analytics" in l]
    assert not [r for r in mock.requests() if r.get("kind") == "rum"]


def test_explicit_account_and_site_tags(mock):
    j, _ = run(mock, dict(ALL_OFF, include_rum_pageload="1", zones="bravo.example",
                          rum_account_tag="acc0acc0acc0acc0acc0acc0acc0acc0",
                          rum_site_tags="bravo.example=s2t2s2t2s2t2s2t2s2t2s2t2s2t2s2t2"))
    assert {e["site"] for e in j.events} == {"bravo.example"}
    assert not [r for r in mock.requests() if r["path"] == "/client/v4/accounts"]


def test_a_zone_without_a_web_analytics_site_is_reported(mock, logger):
    j, _ = run(mock, dict(ALL_OFF, include_rum_pageload="1", include_availability="1", zones="delta.example"),
               logger=logger)
    av = written(j, "cloudflare:availability")
    assert av and not av[0]["available"] and av[0]["reason"] == cc.NO_SITE
    assert cc.NO_SITE == "no Web Analytics site found for this zone (or no page loads in 7 days)"
    assert [l for l in logger.records if "delta.example" in l and "Web Analytics skipped" in l]


# ---- The token, with every set on ----
def test_token_never_logged_with_every_set_on(mock, logger):
    run(mock, dict(include_request_details="1", include_paths="1", include_rum_pageload="1",
                   include_rum_performance="1", include_availability="1"), logger=logger)
    text = "\n".join(logger.records)
    assert "authorised by" in text  # positive control: broken.example echoed the header
    assert TOKEN not in text


# ---- The save-time check behind the input page's validator ----
def check(mock, stanza, token=TOKEN):
    return cc.check_availability(cc.CloudflareClient(token, mock.base), stanza.get("zones"),
                                 cc.Options.from_stanza(stanza))


def test_check_passes_when_some_zone_provides_each_set(mock):
    assert check(mock, {"zones": "alpha.example, echo.example", "include_paths": "1"}) == []
    assert check(mock, {"zones": "alpha.example"}) == []


def test_check_refuses_a_set_no_chosen_zone_provides(mock):
    msgs = check(mock, {"zones": "echo.example", "include_paths": "1"})
    assert msgs == ["Per-path requests: not available for echo.example (not enabled on this plan)"]


def test_check_warns_but_accepts_web_analytics_where_no_site_exists(mock):
    warnings = []
    msgs = cc.check_availability(cc.CloudflareClient(TOKEN, mock.base), "delta.example",
                                 cc.Options.from_stanza({"include_rum_pageload": "1"}), warnings=warnings)
    assert msgs == []
    assert warnings == ["Web Analytics page views: not available for delta.example (no Web Analytics site found "
                        "for this zone (or no page loads in 7 days))"]


def test_check_names_the_missing_permission_as_a_warning(mock):
    warnings = []
    assert cc.check_availability(cc.CloudflareClient(NOACCT, mock.base), "alpha.example",
                                 cc.Options.from_stanza({"include_rum_performance": "1"}), warnings=warnings) == []
    msgs = warnings
    assert len(msgs) == 1 and msgs[0].startswith("Web Analytics performance and Core Web Vitals: not available for "
                                                 "alpha.example (Web Analytics could not be read for account "
                                                 "acc0acc0acc0acc0acc0acc0acc0acc0")
    assert "Account Analytics > Read" in msgs[0]


def test_check_raises_when_cloudflare_cannot_be_reached():
    client = cc.CloudflareClient(TOKEN, "http://127.0.0.1:9/client/v4", timeout=2)
    with pytest.raises(Exception) as exc:
        cc.check_availability(client, "alpha.example", cc.Options.from_stanza({"include_paths": "1"}))
    assert exc.type.__module__.startswith("requests") or isinstance(exc.value, cc.CloudflareError)


# ---- New sets: the checkpoint moves only after the events are written ----
@pytest.mark.parametrize("flag,keypart", [("include_paths", "__paths"), ("include_request_details", "__request_details"),
                                          ("include_rum_pageload", "rumPageloadEventsAdaptiveGroups")])
def test_new_set_checkpoint_only_after_a_successful_write(mock, flag, keypart):
    j = Journal()

    def failing(events, sourcetype=cc.SOURCETYPE):
        raise IOError("stdout closed")

    client = cc.CloudflareClient(TOKEN, mock.base)
    cc.run_input(client, INPUT, "alpha.example", cc.Options.from_stanza(dict(ALL_OFF, **{flag: "1"})), j, failing,
                 cc.Redactor(logging.getLogger("x"), TOKEN))
    assert not [k for k in j.state if keypart in k]
    # Positive control: with a working writer the same run saves that checkpoint, after its events.
    mock.reset()
    j2 = Journal()
    cc.run_input(client, INPUT, "alpha.example", cc.Options.from_stanza(dict(ALL_OFF, **{flag: "1"})), j2, j2.write,
                 cc.Redactor(logging.getLogger("x"), TOKEN))
    ck = [i for i, x in enumerate(j2.log) if x[0] == "checkpoint" and keypart in x[1]]
    ev = [i for i, x in enumerate(j2.log) if x[0] == "event"]
    assert ck and ev and ck[0] > max(ev)
