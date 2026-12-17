"""The optional data sets (1.1.0): request details, per-path requests and Web Analytics (RUM).

Each set is its own tick-box on the input and all are OFF by default, so an
input saved by 1.0.0 collects exactly what it did. The queries use only
fields that Cloudflare's GraphQL schema has (checked by introspection) and
never ask for client IPs, raw user agents, ASNs, query strings, fragments or
cookies. Paths and referrer paths go through cloudflare_sanitise before they
are stored. tests/unit/test_queries.py greps every query.

Kept free of Splunk imports. Python 3.9 compatible.
"""
import hashlib
from datetime import datetime, timedelta, timezone

from cloudflare_sanitise import OTHER, path_kept, sanitise_path, top_n

ISO = "%Y-%m-%dT%H:%M:%SZ"
# granularity -> (GraphQL time dimension, seconds)
GRANULARITY = {"hour": ("datetimeHour", 3600), "15m": ("datetimeFifteenMinutes", 900), "day": ("date", 86400)}
ADAPTIVE = "httpRequestsAdaptiveGroups"
RUM_PAGELOAD = "rumPageloadEventsAdaptiveGroups"
RUM_PERFORMANCE = "rumPerformanceEventsAdaptiveGroups"
RUM_VITALS = "rumWebVitalsEventsAdaptiveGroups"
RUM_DATASETS = (RUM_PAGELOAD, RUM_PERFORMANCE, RUM_VITALS)

SOURCETYPES = {
    "request_details": "cloudflare:traffic:dimensions",
    "paths": "cloudflare:traffic:paths",
    "rum_pageload": "cloudflare:rum:pageload",
    "rum_performance": "cloudflare:rum:performance",
    "rum_web_vitals": "cloudflare:rum:performance",
    "availability": "cloudflare:availability",
}

# ---- Queries. %(period)s is the time dimension for the granularity. ----
Q_ZONE_SETTINGS = """query($z:String!){viewer{zones(filter:{zoneTag:$z}){settings{
  httpRequests1hGroups{enabled maxDuration notOlderThan} httpRequestsAdaptiveGroups{enabled maxDuration notOlderThan}}}}}"""
Q_ACCOUNT_SETTINGS = """query($a:String!){viewer{accounts(filter:{accountTag:$a}){settings{
  rumPageloadEventsAdaptiveGroups{enabled maxDuration notOlderThan}
  rumPerformanceEventsAdaptiveGroups{enabled maxDuration notOlderThan}
  rumWebVitalsEventsAdaptiveGroups{enabled maxDuration notOlderThan}}}}}"""

# Request details: one query per dimension, each summed by period.
DETAIL_DIMENSIONS = {
    "content_type": "edgeResponseContentTypeName",
    "cache_status": "cacheStatus",
    "http_protocol": "clientRequestHTTPProtocol",
    "tls_protocol": "clientSSLProtocol",
    "status_class": "edgeResponseStatus",
}
Q_DETAIL = """query($z:String!,$s:Time!,$e:Time!){viewer{zones(filter:{zoneTag:$z}){
  httpRequestsAdaptiveGroups(limit:10000, filter:{datetime_geq:$s, datetime_lt:$e}){
    count sum{visits edgeResponseBytes} dimensions{%(period)s %(dim)s}
  }}}}"""

# Per-path requests. The period totals let (other) hold what the top rows miss.
Q_PATH_TOTALS = """query($z:String!,$s:Time!,$e:Time!){viewer{zones(filter:{zoneTag:$z}){
  httpRequestsAdaptiveGroups(limit:10000, filter:{datetime_geq:$s, datetime_lt:$e}){
    count sum{visits edgeResponseBytes} dimensions{%(period)s}
  }}}}"""
Q_PATHS = """query($z:String!,$s:Time!,$e:Time!){viewer{zones(filter:{zoneTag:$z}){
  httpRequestsAdaptiveGroups(limit:10000, orderBy:[count_DESC], filter:{datetime_geq:$s, datetime_lt:$e}){
    count sum{visits edgeResponseBytes} dimensions{%(period)s clientRequestPath edgeResponseStatus%(host)s}
  }}}}"""
F_PATH_HOST = " clientRequestHTTPHost"

# Web Analytics page views: one query per breakdown, per site.
RUM_PAGELOAD_DIMENSIONS = {
    "path": "requestPath",
    "referer": "refererHost%(referer_path)s",
    "country": "countryName",
    "browser": "userAgentBrowser",
    "os": "userAgentOS",
    "device": "deviceType",
}
F_REFERER_PATH = " refererPath"
Q_RUM_PAGELOAD = """query($a:String!,$t:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){
  rumPageloadEventsAdaptiveGroups(limit:5000, orderBy:[count_DESC], filter:{siteTag:$t, datetime_geq:$s, datetime_lt:$e}){
    count sum{visits} dimensions{%(period)s requestHost %(dim)s}
  }}}}"""
Q_RUM_PAGELOAD_TOTALS = """query($a:String!,$t:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){
  rumPageloadEventsAdaptiveGroups(limit:5000, filter:{siteTag:$t, datetime_geq:$s, datetime_lt:$e}){
    count sum{visits} dimensions{%(period)s requestHost}
  }}}}"""

PERF_METRICS = ("pageLoadTime", "dnsTime", "connectionTime", "requestTime", "responseTime", "firstPaint",
                "firstContentfulPaint")
Q_RUM_PERFORMANCE = """query($a:String!,$t:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){
  rumPerformanceEventsAdaptiveGroups(limit:5000, orderBy:[count_DESC], filter:{siteTag:$t, datetime_geq:$s, datetime_lt:$e}){
    count sum{visits}
    avg{pageLoadTime dnsTime connectionTime requestTime responseTime firstPaint firstContentfulPaint}
    quantiles{pageLoadTimeP50 pageLoadTimeP75 pageLoadTimeP90 dnsTimeP75 connectionTimeP75 requestTimeP75
              responseTimeP75 firstPaintP75 firstContentfulPaintP75}
    dimensions{%(period)s%(path)s}
  }}}}"""
# First Input Delay is not asked for: Google retired it for INP (March 2024), and with it the query passes
# Cloudflare's 30-field limit per dataset (32 fields with FID was refused on .222 in 1.1.1).
VITALS = ("largestContentfulPaint", "interactionToNextPaint", "cumulativeLayoutShift")
Q_RUM_VITALS = """query($a:String!,$t:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){
  rumWebVitalsEventsAdaptiveGroups(limit:5000, orderBy:[count_DESC], filter:{siteTag:$t, datetime_geq:$s, datetime_lt:$e}){
    count sum{visits lcpGood lcpNeedsImprovement lcpPoor lcpTotal inpGood inpNeedsImprovement inpPoor inpTotal clsGood clsNeedsImprovement clsPoor clsTotal}
    quantiles{largestContentfulPaintP50 largestContentfulPaintP75 largestContentfulPaintP90
              interactionToNextPaintP50 interactionToNextPaintP75 interactionToNextPaintP90
              cumulativeLayoutShiftP50 cumulativeLayoutShiftP75 cumulativeLayoutShiftP90}
    dimensions{%(period)s%(path)s}
  }}}}"""
F_RUM_PATH = " requestPath"

# Web Analytics site discovery without /rum/site_info/list (which needs Account Settings Read): the sites
# that had page loads in an account, with the hosts they were loaded on. Used only to map each site tag to
# a configured zone; the hosts are never written to an event.
Q_RUM_SITES = """query($a:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){
  rumPageloadEventsAdaptiveGroups(limit:1000, orderBy:[count_DESC], filter:{datetime_geq:$s, datetime_lt:$e}){
    count dimensions{siteTag requestHost}
  }}}}"""
RUM_DISCOVERY_DAYS = 7


# ---- Periods and windows ----
def period_seconds(granularity):
    return GRANULARITY[granularity][1]


def floor_period(t, granularity):
    s = period_seconds(granularity)
    epoch = int(t.timestamp())
    return datetime.fromtimestamp(epoch - epoch % s, tz=timezone.utc)


def period_start(value):
    """A period dimension value ("2026-12-17T10:15:00Z" or "2026-12-17") as an ISO time string."""
    v = str(value)
    if len(v) == 10:
        return v + "T00:00:00Z"
    return datetime.strptime(v[:19], "%Y-%m-%dT%H:%M:%S").strftime(ISO)


def window(last_done, now, granularity, lookback_days, lag_hours=2):
    """Closed periods not yet written: (start, end), or None. last_done is the last period written."""
    step = timedelta(seconds=period_seconds(granularity))
    end = floor_period(now - timedelta(hours=lag_hours), granularity)
    reach = timedelta(days=max(1, lookback_days))
    start = last_done + step if last_done else floor_period(end - reach, granularity)
    start = max(start, floor_period(end - max(reach, timedelta(days=7)), granularity))
    return (start, end) if start < end else None


def slices(start, end, max_duration_s, not_older_than_s, now, granularity, cap_s=86400):
    """Period-aligned windows covering [start, end) that the dataset's limits allow."""
    p = period_seconds(granularity)
    oldest = now - timedelta(seconds=not_older_than_s)
    floor = floor_period(oldest, granularity)
    oldest = floor + timedelta(seconds=p) if oldest > floor else floor
    s = max(start, oldest)
    width = min(cap_s, int(max_duration_s))
    width = max(p, width - width % p)
    out = []
    while s < end:
        e = min(s + timedelta(seconds=width), end)
        out.append((s, e))
        s = e
    return out


def event_id(*parts):
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:16]


def base_event(site, period, granularity, dataset, sampled=True):
    return {"period_start": period, "site": site, "granularity": granularity, "dataset": dataset,
            "sampled": sampled}


def status_class(status):
    try:
        return "%dxx" % (int(status) // 100)
    except (TypeError, ValueError):
        return "unknown"


# ---- Request details ----
def detail_query(dimension, granularity):
    return Q_DETAIL % {"period": GRANULARITY[granularity][0], "dim": DETAIL_DIMENSIONS[dimension]}


def detail_events(site, granularity, dimension, groups):
    pdim = GRANULARITY[granularity][0]
    field = DETAIL_DIMENSIONS[dimension]
    agg = {}
    for g in groups:
        d = g["dimensions"]
        value = d.get(field)
        value = status_class(value) if dimension == "status_class" else (str(value) if value not in (None, "") else "unknown")
        a = agg.setdefault((period_start(d[pdim]), value), [0, 0, 0])
        a[0] += g.get("count") or 0
        a[1] += (g.get("sum") or {}).get("visits") or 0
        a[2] += (g.get("sum") or {}).get("edgeResponseBytes") or 0
    out = []
    for (period, value), (req, visits, b) in sorted(agg.items()):
        e = base_event(site, period, granularity, "request_details")
        e.update(dimension=dimension, value=value, requests=req, visits=visits, bytes=b,
                 id=event_id(site, "request_details", granularity, period, dimension, value))
        out.append(e)
    return out


# ---- Paths ----
def paths_query(granularity, include_host):
    return Q_PATHS % {"period": GRANULARITY[granularity][0], "host": F_PATH_HOST if include_host else ""}


def path_totals_query(granularity):
    return Q_PATH_TOTALS % {"period": GRANULARITY[granularity][0]}


def path_events(site, granularity, groups, totals, n, include=None, exclude=None, include_host=False):
    """One event per period and sanitised path (and hostname), the top n by requests, the rest as (other).

    The field is "hostname", never "host": a JSON "host" would collide with Splunk's own host field."""
    pdim = GRANULARITY[granularity][0]
    per_period = {}
    for g in groups:
        d = g["dimensions"]
        period = period_start(d[pdim])
        clean = sanitise_path(d.get("clientRequestPath"))
        if not path_kept(clean, include, exclude):
            clean = OTHER
        host = str(d.get("clientRequestHTTPHost") or "") if include_host else ""
        rows = per_period.setdefault(period, {})
        r = rows.setdefault((host, clean), {"path": clean, "hostname": host, "requests": 0, "visits": 0, "bytes": 0,
                                              "status_1xx": 0, "status_2xx": 0, "status_3xx": 0,
                                              "status_4xx": 0, "status_5xx": 0})
        c = g.get("count") or 0
        r["requests"] += c
        r["visits"] += (g.get("sum") or {}).get("visits") or 0
        r["bytes"] += (g.get("sum") or {}).get("edgeResponseBytes") or 0
        k = "status_" + status_class(d.get("edgeResponseStatus"))
        if k in r:
            r[k] += c
    tot = {}
    for g in totals:
        period = period_start(g["dimensions"][pdim])
        tot[period] = {"requests": g.get("count") or 0, "visits": (g.get("sum") or {}).get("visits") or 0,
                       "bytes": (g.get("sum") or {}).get("edgeResponseBytes") or 0}
    numeric = ["requests", "visits", "bytes", "status_1xx", "status_2xx", "status_3xx", "status_4xx", "status_5xx"]
    out = []
    for period in sorted(set(per_period) | set(tot)):
        rows = [dict(r) for r in per_period.get(period, {}).values()]
        for r in rows:
            r["path_key"] = "%s%s" % (r["hostname"], r["path"])
        kept = top_n(rows, n, label="path_key", numeric=numeric, totals=tot.get(period))
        for r in kept:
            e = base_event(site, period, granularity, "paths")
            if r["path_key"] == OTHER:
                e.update(path=OTHER)
                if include_host:
                    e["hostname"] = ""
            else:
                e.update(path=r["path"])
                if include_host:
                    e["hostname"] = r["hostname"]
            e.update((k, r.get(k, 0)) for k in numeric)
            e["id"] = event_id(site, "paths", granularity, period, e.get("hostname", ""), e["path"])
            out.append(e)
    return out


# ---- Web Analytics ----
def rum_pageload_query(dimension, granularity, include_referer_path):
    dim = RUM_PAGELOAD_DIMENSIONS[dimension] % {"referer_path": F_REFERER_PATH if include_referer_path else ""}
    return Q_RUM_PAGELOAD % {"period": GRANULARITY[granularity][0], "dim": dim}


def rum_pageload_totals_query(granularity):
    return Q_RUM_PAGELOAD_TOTALS % {"period": GRANULARITY[granularity][0]}


def _rum_value(dimension, d, include_referer_path):
    if dimension == "path":
        return sanitise_path(d.get("requestPath"))
    if dimension == "referer":
        host = str(d.get("refererHost") or "")
        if not host:
            return "(direct)"
        return host + (sanitise_path(d.get("refererPath")) if include_referer_path else "")
    v = d.get({"country": "countryName", "browser": "userAgentBrowser", "os": "userAgentOS",
               "device": "deviceType"}[dimension])
    return str(v) if v not in (None, "") else "unknown"


def _rum_host(d):
    return str(d.get("requestHost") or "").lower().rstrip(".")


def rum_pageload_events(site, site_tag, granularity, dimension, groups, totals, n, include_referer_path=False,
                        include=None, exclude=None):
    """One event per period, page host and value. "hostname" is the page's host (requestHost), so traffic on a
    dev or other subdomain of the zone can be filtered out in Splunk; never "host", which is Splunk's own.
    Top N and (other) are per period and hostname."""
    pdim = GRANULARITY[granularity][0]
    per_key = {}  # (period, hostname) -> {value: row}
    for g in groups:
        d = g["dimensions"]
        key = (period_start(d[pdim]), _rum_host(d))
        value = _rum_value(dimension, d, include_referer_path)
        if dimension == "path" and not path_kept(value, include, exclude):
            value = OTHER
        r = per_key.setdefault(key, {}).setdefault(value, {"value": value, "page_views": 0, "visits": 0})
        r["page_views"] += g.get("count") or 0
        r["visits"] += (g.get("sum") or {}).get("visits") or 0
    tot = {}
    for g in totals:
        t = tot.setdefault((period_start(g["dimensions"][pdim]), _rum_host(g["dimensions"])),
                           {"page_views": 0, "visits": 0})
        t["page_views"] += g.get("count") or 0
        t["visits"] += (g.get("sum") or {}).get("visits") or 0
    out = []
    for period, hostname in sorted(per_key):
        rows = list(per_key[(period, hostname)].values())
        if dimension in ("path", "referer"):
            rows = top_n(rows, n, key="page_views", label="value", numeric=["page_views", "visits"],
                         totals=tot.get((period, hostname)))
        for r in rows:
            e = base_event(site, period, granularity, "rum_pageload")
            e.update(site_tag=site_tag, hostname=hostname, dimension=dimension, value=r["value"],
                     page_views=r["page_views"], visits=r["visits"],
                     id=event_id(site, site_tag, "rum_pageload", granularity, period, hostname, dimension,
                                 r["value"]))
            out.append(e)
    return out


def rum_performance_query(granularity, per_path):
    return Q_RUM_PERFORMANCE % {"period": GRANULARITY[granularity][0], "path": F_RUM_PATH if per_path else ""}


def rum_vitals_query(granularity, per_path):
    return Q_RUM_VITALS % {"period": GRANULARITY[granularity][0], "path": F_RUM_PATH if per_path else ""}


def _merge_weighted(rows, fields):
    """Merge rows that sanitise to the same path: counts add, timings are count-weighted means."""
    out = {"count": sum(r["count"] for r in rows), "visits": sum(r["visits"] for r in rows),
           "merged": len(rows) > 1}
    for f in fields:
        vals = [(r["values"].get(f), r["count"]) for r in rows if r["values"].get(f) is not None]
        if vals:
            w = sum(c for _, c in vals) or 1
            out[f] = round(sum(v * c for v, c in vals) / w, 4)
    for f in rows[0].get("sums", {}):
        out[f] = sum(r["sums"].get(f) or 0 for r in rows)
    return out


def rum_timing_events(site, site_tag, granularity, dataset, groups, n, include=None, exclude=None, per_path=True):
    """rum_performance or rum_web_vitals events: one per period and sanitised path (top n), or "(all)"."""
    pdim = GRANULARITY[granularity][0]
    per_period = {}
    for g in groups:
        d = g["dimensions"]
        period = period_start(d[pdim])
        path = sanitise_path(d.get("requestPath")) if per_path else "(all)"
        if per_path and not path_kept(path, include, exclude):
            path = OTHER
        values = {}
        for k, v in (g.get("quantiles") or {}).items():
            values[k] = v
        for k, v in (g.get("avg") or {}).items():
            values["avg_" + k] = v
        sums = {k: v for k, v in (g.get("sum") or {}).items() if k != "visits"}
        per_period.setdefault(period, {}).setdefault(path, []).append(
            {"count": g.get("count") or 0, "visits": (g.get("sum") or {}).get("visits") or 0,
             "values": values, "sums": sums})
    out = []
    for period in sorted(per_period):
        merged = []
        for path, rows in per_period[period].items():
            fields = sorted({k for r in rows for k in r["values"]})
            m = _merge_weighted(rows, fields)
            m["path"] = path
            merged.append(m)
        merged.sort(key=lambda r: (-r["count"], r["path"]))
        if per_path:
            merged = merged[:max(1, n)]
        for m in merged:
            e = base_event(site, period, granularity, dataset)
            e["site_tag"] = site_tag
            e.update((k, v) for k, v in m.items())
            e["samples"] = e.pop("count")
            e["id"] = event_id(site, site_tag, dataset, granularity, period, m["path"])
            out.append(e)
    return out


# ---- Web Analytics discovery ----
def map_rum_sites(sites, zone_tags):
    """[(zone name, site tag, host)] for the Web Analytics sites that belong to a visible zone.

    sites: /accounts/{id}/rum/site_info/list results. zone_tags: {zone name: zone tag}.
    A site belongs to a zone by its ruleset zone_tag, else by its host being the
    zone or a subdomain of it (the longest zone name wins).
    """
    by_tag = {tag: name for name, tag in zone_tags.items()}
    out = []
    for s in sites:
        tag = s.get("site_tag")
        host = str(s.get("host") or "").lower().rstrip(".")
        zone = by_tag.get((s.get("ruleset") or {}).get("zone_tag") or "")
        if not zone and host:
            matches = [z for z in zone_tags if host == z or host.endswith("." + z)]
            zone = max(matches, key=len) if matches else None
        if tag and zone:
            out.append((zone, tag, host))
    return sorted(out)


def availability_event(site, dataset, data_set, available, reason, settings=None, now=None, scope="zone"):
    settings = settings or {}
    # One event per run: the run's own time (to the second) is the period and part of the id.
    t = (now or datetime.now(timezone.utc)).replace(microsecond=0).strftime(ISO)
    e = base_event(site, t, "run", "availability", sampled=False)
    e.update(cloudflare_dataset=dataset, data_set=data_set, scope=scope, available=bool(available),
             reason=reason, max_duration=settings.get("maxDuration"), not_older_than=settings.get("notOlderThan"),
             id=event_id(site, "availability", dataset, data_set, t))
    return e
