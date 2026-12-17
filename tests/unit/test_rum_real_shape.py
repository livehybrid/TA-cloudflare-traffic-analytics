"""The real shape of William's estate, from node-home's read-only check (#146, 17 Dec 2026), with fake ids.

7 zones in 2 accounts; /rum/site_info/list answers 403 on BOTH accounts; GraphQL by accountTag works.
Seven days of page loads by (requestHost, siteTag):
- Cultivar account: blog.theenduringgardener.com A 640; www.cultivargreenhouses.co.uk B 550 and the bare
  cultivargreenhouses.co.uk B 10; www.cultivar.com C 470; nothing for cultivargreenhouses.com.
- Will account: ONE site D on my-dev.searoclock.com 99, searoclock.com 25 and my.searoclock.com 12;
  theblackout.co.uk E 16 and www.theblackout.co.uk E 1; livehybrid.com F 1.

The expected (zone, site, account) triples below are written out by hand from that table, not derived.
"""
import logging

import cloudflare_collector as cc
from test_run import Journal

CULT = "c0ffee00c0ffee00c0ffee00c0ffee00"  # fake account ids
WILL = "e4870000e4870000e4870000e4870000"
A, B, C, D, E, F = ("%s%s" % (x, "0" * 31) for x in "abcdef")
ZONES = {"cultivar.com": CULT, "cultivargreenhouses.co.uk": CULT, "theenduringgardener.com": CULT,
         "cultivargreenhouses.com": CULT, "searoclock.com": WILL, "livehybrid.com": WILL,
         "theblackout.co.uk": WILL}
PAGE_LOADS = {
    CULT: [("blog.theenduringgardener.com", A, 640), ("www.cultivargreenhouses.co.uk", B, 550),
           ("cultivargreenhouses.co.uk", B, 10), ("www.cultivar.com", C, 470)],
    WILL: [("my-dev.searoclock.com", D, 99), ("searoclock.com", D, 25), ("my.searoclock.com", D, 12),
           ("theblackout.co.uk", E, 16), ("www.theblackout.co.uk", E, 1), ("livehybrid.com", F, 1)],
}
EXPECTED = [("cultivar.com", C, CULT), ("cultivargreenhouses.co.uk", B, CULT), ("livehybrid.com", F, WILL),
            ("searoclock.com", D, WILL), ("theblackout.co.uk", E, WILL), ("theenduringgardener.com", A, CULT)]
DAY = 86400
SETTINGS = {k: {"enabled": True, "maxDuration": DAY, "notOlderThan": 7 * DAY} for k in
            ("rumPageloadEventsAdaptiveGroups", "rumPerformanceEventsAdaptiveGroups",
             "rumWebVitalsEventsAdaptiveGroups")}
ZONE_LIMITS = {"httpRequests1hGroups": {"enabled": True, "maxDuration": 3 * DAY, "notOlderThan": 3 * DAY},
               "httpRequestsAdaptiveGroups": {"enabled": True, "maxDuration": DAY, "notOlderThan": DAY}}


class RealShape(cc.CloudflareClient):
    """Answers as Cloudflare did for that token; records the account of every GraphQL request."""

    def __init__(self):
        super().__init__("cftokREALSHAPE0123456789abcdef", "http://unused.invalid/client/v4")
        self.asked = []  # (kind, account, site tag)

    def get(self, path):
        if path.startswith("/zones"):
            return {"success": True, "result_info": {"total_pages": 1},
                    "result": [{"id": "z%031d" % i, "name": n, "account": {"id": a}}
                               for i, (n, a) in enumerate(sorted(ZONES.items()))]}
        if path.startswith("/accounts?"):
            return {"success": True, "result": [], "result_info": {"total_pages": 1}}  # lists 0
        if "/rum/site_info/list" in path:
            raise cc.CloudflareError("HTTP 403: Authentication error")
        raise AssertionError("unexpected GET " + path)

    def graphql(self, query, variables, scope="zones"):
        if scope == "zones":
            return [{"settings": ZONE_LIMITS}][0]["settings"] if "settings{" in query else []
        a = variables["a"]
        self.asked.append(("settings" if "settings{" in query else "sites" if "$t" not in query else "rum",
                           a, variables.get("t")))
        if "settings{" in query:
            return SETTINGS
        if "$t" not in query:  # discovery: rows grouped by siteTag and requestHost
            return [{"count": n, "dimensions": {"siteTag": t, "requestHost": h}} for h, t, n in PAGE_LOADS[a]]
        return []


def test_discovery_finds_each_site_once_in_its_zone_and_account():
    client = RealShape()
    visible = client.zones()
    found, missing, reason = cc.discover_rum(client, sorted(visible), visible,
                                             cc.Options.from_stanza({"include_rum_pageload": "1"}), None)
    assert reason is None
    assert found == EXPECTED  # one triple per site: D's three hosts and B's and E's two each are deduped
    assert missing == {"cultivargreenhouses.com": cc.NO_SITE}
    assert {a for k, a, _t in client.asked if k == "sites"} == {CULT, WILL}  # both site lists were refused


def test_every_query_goes_to_the_account_of_its_site():
    client = RealShape()
    j = Journal()
    cc.run_input(client, "cloudflare_traffic://real", "*", cc.Options.from_stanza(
        {"include_totals": "0", "include_exact_dimensions": "0", "include_device": "0",
         "include_rum_pageload": "1", "include_rum_performance": "1"}), j, j.write,
        cc.Redactor(logging.getLogger("real"), client.token))
    truth = {t: a for _z, t, a in EXPECTED}
    rum = [(t, a) for k, a, t in client.asked if k == "rum"]
    assert {t for t, _a in rum} == set(truth)
    assert [(t, a) for t, a in rum if truth[t] != a] == []


def test_the_save_is_accepted_with_one_warning():
    client = RealShape()
    warnings = []
    refusals = cc.check_availability(client, "*", cc.Options.from_stanza(
        {"include_rum_pageload": "1", "include_rum_performance": "1", "include_availability": "1",
         "rum_account_tag": WILL}), warnings=warnings)
    assert refusals == []
    assert warnings == [
        "Web Analytics page views: not available for cultivargreenhouses.com (%s)" % cc.NO_SITE,
        "Web Analytics performance and Core Web Vitals: not available for cultivargreenhouses.com (%s)" % cc.NO_SITE]
