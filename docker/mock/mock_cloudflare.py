#!/usr/bin/env python3
"""Mock Cloudflare API for the integration and unit tests. Stdlib only.

Deterministic synthetic traffic, no real zones. It honours what the add-on
sends, because a mock that ignores parameters hides bugs:

- GET  /client/v4/user/tokens/verify  "active" for a token in TOKENS, 401 otherwise.
- GET  /client/v4/zones               paged: per_page is capped at PAGE_CAP, so the
                                      zone list always spans several pages.
- POST /client/v4/graphql             the three queries the add-on makes:
    settings  per-zone maxDuration and notOlderThan;
    hourly    httpRequests1hGroups for the zoneTag, only the closed hours in
              [datetime_geq, datetime_lt), refused like Cloudflare when the window
              is wider than maxDuration or older than notOlderThan;
    device    httpRequestsAdaptiveGroups, the same filters, several rows an hour.
  broken.example answers every hourly query with a GraphQL error that echoes the
  Authorization header back, so the add-on's redaction is exercised.

Test hooks (never on the real API):
- GET  /_mock/served    every (zone, dataset, hour) group returned, in order.
- GET  /_mock/requests  every request: path, query kind, zone, window, whether auth matched.
- GET  /_mock/zones     {zone name: zone tag}.
- POST /_mock/reset     clears both logs.

Run as a script (the docker image) or start_server() in-process (unit tests).
"""
import hashlib
import json
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ISO = "%Y-%m-%dT%H:%M:%SZ"
DAY = 86400
# Tokens the mock accepts. Integration tests make a fresh one per run and add it
# through MOCK_TOKENS (comma separated); tokens starting "cftok" are always accepted.
TOKENS = set(t for t in os.environ.get("MOCK_TOKENS", "").split(",") if t)
PAGE_CAP = int(os.environ.get("MOCK_ZONES_PAGE_CAP", "2"))

FREE = {"httpRequests1hGroups": {"enabled": True, "maxDuration": 3 * DAY, "notOlderThan": 3 * DAY + 3600},
        "httpRequestsAdaptiveGroups": {"enabled": True, "maxDuration": DAY, "notOlderThan": DAY + 3600}}
PRO = {"httpRequests1hGroups": {"enabled": True, "maxDuration": 3 * DAY, "notOlderThan": 7 * DAY + 3600},
       "httpRequestsAdaptiveGroups": {"enabled": True, "maxDuration": DAY, "notOlderThan": 3 * DAY}}
# A narrow maxDuration (6 hours), so collecting needs many slices.
NARROW = {"httpRequests1hGroups": {"enabled": True, "maxDuration": 6 * 3600, "notOlderThan": 2 * DAY},
          "httpRequestsAdaptiveGroups": {"enabled": True, "maxDuration": 6 * 3600, "notOlderThan": DAY}}
NO_ADAPTIVE = {"httpRequests1hGroups": dict(FREE["httpRequests1hGroups"]),
               "httpRequestsAdaptiveGroups": {"enabled": False, "maxDuration": 0, "notOlderThan": 0}}
ZONES = [  # name, tag, limits
    ("alpha.example", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", FREE),
    ("bravo.example", "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", PRO),
    ("broken.example", "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5", FREE),
    ("charlie.example", "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3", NARROW),
    ("delta.example", "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4", FREE),
    # A plan without the adaptive dataset: device, request details and paths are not available.
    ("echo.example", "f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6", NO_ADAPTIVE),
]
BROKEN = "broken.example"

# Paths with the shapes seen in real data on 16 Dec 2026: none of the planted
# secrets may reach Splunk (tests search the index for them).
PLANTED_RESET = "Qm9vbGVhbi1zZWNyZXQtdG9rZW4tZm9yLXRlc3Rp_x9"  # 43-character base64url
PLANTED = {
    "claim": "4edgcmxy9m",
    "reset": PLANTED_RESET,
    "query": "token=abc123planted",
    "uuid": "3f2b8c9e-1d4a-4b6f-9e2a-7c5d1e0f8a9b",
    "email": "planted.person@example.com",
}
PATHS = ["/", "/sky/whats-flying-over-my-house", "/blog/2026/12/winter-sowing", "/shop/cart",
         "/claim/" + PLANTED["claim"], "/reset/" + PLANTED["reset"], "/x?" + PLANTED["query"],
         "/orders/" + PLANTED["uuid"] + "/receipt", "/u/" + PLANTED["email"], "/invite/AbCdEfGh#frag"]
VOCAB = {
    "edgeResponseContentTypeName": ["html", "js", "css", "png", "json"],
    "cacheStatus": ["hit", "miss", "dynamic", "expired"],
    "clientRequestHTTPProtocol": ["HTTP/1.1", "HTTP/2", "HTTP/3"],
    "clientSSLProtocol": ["TLSv1.2", "TLSv1.3", "none"],
    "edgeResponseStatus": [200, 301, 404, 500],
    "clientRequestPath": PATHS,
    "requestPath": PATHS,
    "refererHost": ["", "www.google.com", "news.example.org"],
    "refererPath": ["/search", "/reset/" + PLANTED["reset"], "/claim/" + PLANTED["claim"]],
    "countryName": ["GB", "US", "DE"],
    "userAgentBrowser": ["Chrome", "Safari", "Firefox"],
    "userAgentOS": ["Windows", "iOS", "Android"],
    "deviceType": ["desktop", "mobile"],
    "clientDeviceType": ["desktop", "mobile", "tablet"],
}

# Web Analytics across two accounts, as on 17 Dec 2026 (zones split between two Cloudflare accounts).
# - ACCOUNT holds alpha, broken and charlie. Its /rum/site_info/list works: a site for alpha (by zone tag)
#   and one for a host in no configured zone.
# - ACCOUNT_B holds bravo, delta and echo. Its /rum/site_info/list answers 403 (it needs Account Settings
#   Read), so its sites are only found from page loads: a site loaded on www.bravo.example and bravo.example.
# GET /accounts lists ACCOUNT only; tokens starting "cftoknolist" list none (as the real token does) and
# tokens starting "cftoknoacct" see no account at all. Each zone carries its account.id in GET /zones.
# The "_" keys are the mock's own truth and are never served.
ACCOUNT = "acc0acc0acc0acc0acc0acc0acc0acc0"
ACCOUNT_B = "e487e487e487e487e487e487e487e487"
ACCOUNTS = (ACCOUNT, ACCOUNT_B)
ZONE_ACCOUNT = {"alpha.example": ACCOUNT, "broken.example": ACCOUNT, "charlie.example": ACCOUNT,
                "bravo.example": ACCOUNT_B, "delta.example": ACCOUNT_B, "echo.example": ACCOUNT_B}
SITE_INFO_REFUSED = {ACCOUNT_B}
RUM_SETTINGS = {
    "rumPageloadEventsAdaptiveGroups": {"enabled": True, "maxDuration": DAY, "notOlderThan": 7 * DAY},
    "rumPerformanceEventsAdaptiveGroups": {"enabled": True, "maxDuration": DAY, "notOlderThan": 7 * DAY},
    "rumWebVitalsEventsAdaptiveGroups": {"enabled": True, "maxDuration": DAY, "notOlderThan": 7 * DAY},
}
ACCOUNT_RUM_SETTINGS = {}  # per-account overrides of RUM_SETTINGS (tests set them)
RUM_SITES = [
    {"site_tag": "s1t1s1t1s1t1s1t1s1t1s1t1s1t1s1t1", "host": "alpha.example",
     "ruleset": {"zone_tag": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"}, "_zone": "alpha.example", "_account": ACCOUNT,
     "_hosts": ["alpha.example"]},
    {"site_tag": "s2t2s2t2s2t2s2t2s2t2s2t2s2t2s2t2", "host": "www.bravo.example", "ruleset": {},
     "_zone": "bravo.example", "_account": ACCOUNT_B, "_hosts": ["www.bravo.example", "bravo.example"]},
    {"site_tag": "s9t9s9t9s9t9s9t9s9t9s9t9s9t9s9t9", "host": "elsewhere.example", "ruleset": {},
     "_zone": "elsewhere.example", "_account": ACCOUNT, "_hosts": ["elsewhere.example"]},
]
BY_TAG = {tag: (name, limits) for name, tag, limits in ZONES}
COUNTRIES = ["GB", "US", "DE", "FR", "JP", "BR", "IN", "XX"]
STATUSES = [200, 301, 304, 404, 500, 503]
BROWSERS = ["Chrome", "Safari", "Firefox", "Edge"]
DEVICES = ["desktop", "mobile", "tablet"]

LOCK = threading.Lock()
SERVED = []
REQUESTS = []


def _n(*parts):
    """A stable pseudo-random integer for the parts."""
    return int(hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:8], 16)


def _parse(t):
    return datetime.strptime(t, ISO).replace(tzinfo=timezone.utc)


def _closed_hours(start, end, now):
    """Whole hours h with start <= h < end that have ended by now."""
    h = start.replace(minute=0, second=0, microsecond=0)
    if h < start:
        h += timedelta(hours=1)
    out = []
    while h < end and h + timedelta(hours=1) <= now:
        out.append(h)
        h += timedelta(hours=1)
    return out


def hourly_group(name, hour):
    hs = hour.strftime(ISO)
    countries = [c for c in COUNTRIES if _n(name, hs, c) % 4]
    cmap = [{"clientCountryName": c, "requests": 10 + _n(name, hs, c, "r") % 500,
             "threats": _n(name, hs, c, "t") % 3, "bytes": 1000 + _n(name, hs, c, "b") % 90000} for c in countries]
    smap = [{"edgeResponseStatus": s, "requests": 1 + _n(name, hs, s) % 300} for s in STATUSES]
    bmap = [{"uaBrowserFamily": b, "pageViews": _n(name, hs, b) % 50} for b in BROWSERS]
    requests = sum(c["requests"] for c in cmap)
    return {"dimensions": {"datetime": hs}, "uniq": {"uniques": 1 + _n(name, hs, "u") % 80},
            "sum": {"requests": requests, "pageViews": sum(b["pageViews"] for b in bmap),
                    "bytes": sum(c["bytes"] for c in cmap), "cachedRequests": requests // 3,
                    "cachedBytes": sum(c["bytes"] for c in cmap) // 4, "threats": sum(c["threats"] for c in cmap),
                    "encryptedRequests": requests - requests // 10,
                    "countryMap": cmap, "responseStatusMap": smap, "browserMap": bmap}}


def device_rows(name, hour):
    hs = hour.strftime(ISO)
    rows = []
    for d in DEVICES:
        for part in range(2):  # Cloudflare returns several sampled rows per hour and device
            rows.append({"count": 1 + _n(name, hs, d, part) % 40,
                         "sum": {"visits": _n(name, hs, d, part, "v") % 20,
                                 "edgeResponseBytes": 500 + _n(name, hs, d, part, "b") % 9000},
                         "dimensions": {"datetimeHour": hs, "clientDeviceType": d}})
    return rows


def _error(message):
    return {"data": None, "errors": [{"message": message}]}


def _block(query, name):
    m = re.search(name + r"\{([^}]*)\}", query)
    return m.group(1).split() if m else []


def _period_dim(dims):
    for d in ("datetimeHour", "datetimeFifteenMinutes", "date", "datetime"):
        if d in dims:
            return d
    return None


PERIOD_S = {"datetimeHour": 3600, "datetimeFifteenMinutes": 900, "date": 86400, "datetime": 3600}


def _periods(start, end, now, seconds):
    """Whole periods p with start <= p < end that have ended by now."""
    epoch = int(start.timestamp())
    p = datetime.fromtimestamp(epoch - epoch % seconds, tz=timezone.utc)
    if p < start:
        p += timedelta(seconds=seconds)
    out = []
    while p < end and p + timedelta(seconds=seconds) <= now:
        out.append(p)
        p += timedelta(seconds=seconds)
    return out


def _period_value(dim, p):
    return p.strftime("%Y-%m-%d") if dim == "date" else p.strftime(ISO)


def _vocab(dim, zone):
    if dim == "clientRequestHTTPHost":
        return [zone, "www." + zone]
    if dim == "requestHost":
        return ["www." + zone]
    return VOCAB.get(dim, ["x"])


def generic_rows(zone, query, dataset, periods, pdim, hosts=None):
    """Rows for any adaptive or RUM query: every combination of the requested dimensions, per period.
    hosts: the requestHost values of a Web Analytics site (else www.<zone>)."""
    dims = [d for d in _block(query, "dimensions") if d != pdim]
    sums, avgs, quants = _block(query, "sum"), _block(query, "avg"), _block(query, "quantiles")
    combos = [[]]
    for d in dims:
        combos = [c + [(d, v)] for c in combos for v in (hosts if hosts and d == "requestHost" else _vocab(d, zone))]
    rows = []
    for p in periods:
        pv = _period_value(pdim, p)
        for combo in combos:
            key = (zone, dataset, pv) + tuple(combo)
            count = _n(*key) % 40 + 1
            row = {"count": count, "dimensions": dict([(pdim, pv)] + combo)}
            if sums:
                row["sum"] = {f: (_n(*(key + (f,))) % count + 1 if f != "edgeResponseBytes"
                                  else 500 + _n(*(key + (f,))) % 9000) for f in sums}
            if avgs:
                row["avg"] = {f: 50 + _n(*(key + (f,))) % 900 for f in avgs}
            if quants:
                row["quantiles"] = {f: (round((_n(*(key + (f,))) % 300) / 1000.0, 3) if f.startswith("cumulative")
                                        else 100 + _n(*(key + (f,))) % 4000) for f in quants}
            rows.append(row)
    if "count_DESC" in query:
        rows.sort(key=lambda r: -r["count"])
    m = re.search(r"limit:\s*(\d+)", query)
    return rows[:int(m.group(1))] if m else rows


def _window_error(lim, start, end, now):
    if lim.get("enabled") is False:
        return "this dataset is not available on the zone's plan"
    if (end - start).total_seconds() > lim["maxDuration"]:
        return "cannot request a time range wider than %ds" % lim["maxDuration"]
    # A minute of slack, as the add-on and the mock read their clocks moments apart.
    if start < now - timedelta(seconds=lim["notOlderThan"] + 60):
        return "cannot request data older than %ds" % lim["notOlderThan"]
    return None


def graphql(body, auth_header, now=None):
    """(response, request record) for one GraphQL POST."""
    now = now or datetime.now(timezone.utc)
    query = body.get("query") or ""
    v = body.get("variables") or {}
    flat = query.replace(" ", "").replace("\n", "")
    if "accounts(filter:{accountTag:$a})" in flat:
        return account_graphql(query, flat, v, auth_header, now)
    dims = _block(query, "dimensions")
    kind = ("settings" if "settings{" in flat else
            "hourly" if "httpRequests1hGroups(" in query else
            ("device" if sorted(dims) == ["clientDeviceType", "datetimeHour"] else "adaptive")
            if "httpRequestsAdaptiveGroups(" in query else "unknown")
    tag = v.get("z")
    rec = {"kind": kind, "zone_tag": tag, "s": v.get("s"), "e": v.get("e"), "query": query}
    m = re.search(r"zoneTag:\s*\$z", query)
    if not m or tag not in BY_TAG:
        return _error("zone '%s' does not exist or you do not have access" % tag), rec
    name, limits = BY_TAG[tag]
    rec["zone"] = name
    if kind == "settings":
        return {"data": {"viewer": {"zones": [{"settings": limits}]}}, "errors": None}, rec
    if kind == "unknown":
        return _error("unknown query"), rec
    if not ("datetime_geq:$s" in flat and "datetime_lt:$e" in flat):
        return _error("the mock needs datetime_geq and datetime_lt filters"), rec
    dataset = "httpRequests1hGroups" if kind == "hourly" else "httpRequestsAdaptiveGroups"
    try:
        start, end = _parse(v["s"]), _parse(v["e"])
    except (KeyError, ValueError):
        return _error("bad time variables"), rec
    err = _window_error(limits[dataset], start, end, now)
    if err:
        return _error(err), rec
    if name == BROKEN and kind == "hourly":
        # Echo the credential, as some upstream errors do: the add-on must not log it.
        return _error("internal error for request authorised by '%s'" % auth_header), rec
    if kind in ("hourly", "device"):
        hours = _closed_hours(start, end, now)
        groups = [hourly_group(name, h) for h in hours] if kind == "hourly" else \
            [r for h in hours for r in device_rows(name, h)]
        with LOCK:
            SERVED.extend({"zone": name, "dataset": kind, "hour": h.strftime(ISO)} for h in hours)
    else:
        pdim = _period_dim(dims)
        if not pdim:
            return _error("the mock needs a time dimension"), rec
        periods = _periods(start, end, now, PERIOD_S[pdim])
        groups = generic_rows(name, query, dataset, periods, pdim)
        with LOCK:
            SERVED.extend({"zone": name, "dataset": "adaptive", "granularity": pdim,
                           "hour": p.strftime(ISO), "dims": sorted(d for d in dims if d != pdim)} for p in periods)
    return {"data": {"viewer": {"zones": [{dataset: groups}]}}, "errors": None}, rec


def account_graphql(query, flat, v, auth_header, now):
    account, site = v.get("a"), v.get("t")
    rec = {"kind": "rum_settings" if "settings{" in flat else "rum", "account": account, "site_tag": site,
           "s": v.get("s"), "e": v.get("e"), "query": query}
    if not _account_ok(auth_header) or account not in ACCOUNTS:
        return _error("not authorized for that account"), rec
    settings = ACCOUNT_RUM_SETTINGS.get(account, RUM_SETTINGS)
    if "settings{" in flat:
        return {"data": {"viewer": {"accounts": [{"settings": settings}]}}, "errors": None}, rec
    dataset = next((d for d in RUM_SETTINGS if d + "(" in query), None)
    if not dataset:
        return _error("unknown query"), rec
    if "siteTag:$t" not in flat:
        if sorted(_block(query, "dimensions")) == ["requestHost", "siteTag"]:
            return rum_sites_by_pageload(query, v, account, dataset, rec, now)
        return _error("the mock needs a siteTag filter"), rec
    # As Cloudflare does: a site tag of another account matches nothing in this one.
    sites = {s["site_tag"]: s for s in RUM_SITES if s["_account"] == account}
    if site not in sites:
        return {"data": {"viewer": {"accounts": [{dataset: []}]}}, "errors": None}, rec
    rec["zone"] = sites[site]["_zone"]
    try:
        start, end = _parse(v["s"]), _parse(v["e"])
    except (KeyError, ValueError):
        return _error("bad time variables"), rec
    err = _window_error(settings[dataset], start, end, now)
    if err:
        return _error(err), rec
    dims = _block(query, "dimensions")
    pdim = _period_dim(dims)
    periods = _periods(start, end, now, PERIOD_S[pdim])
    groups = generic_rows(sites[site]["_zone"], query, dataset, periods, pdim, hosts=sites[site]["_hosts"])
    with LOCK:
        SERVED.extend({"zone": sites[site]["_zone"], "dataset": dataset, "granularity": pdim, "hour": p.strftime(ISO),
                       "dims": sorted(d for d in dims if d != pdim)} for p in periods)
    return {"data": {"viewer": {"accounts": [{dataset: groups}]}}, "errors": None}, rec


def rum_sites_by_pageload(query, v, account, dataset, rec, now):
    """Page loads of one account grouped by siteTag and requestHost (site discovery without site_info)."""
    rec["kind"] = "rum_sites"
    try:
        start, end = _parse(v["s"]), _parse(v["e"])
    except (KeyError, ValueError):
        return _error("bad time variables"), rec
    err = _window_error(ACCOUNT_RUM_SETTINGS.get(account, RUM_SETTINGS)[dataset], start, end, now)
    if err:
        return _error(err), rec
    groups = [{"count": 10 + i, "dimensions": {"siteTag": s["site_tag"], "requestHost": h}}
              for s in RUM_SITES if s["_account"] == account for i, h in enumerate(s["_hosts"])]
    return {"data": {"viewer": {"accounts": [{dataset: groups}]}}, "errors": None}, rec


def _account_ok(auth_header):
    return _token_ok(auth_header) and not auth_header[len("Bearer "):].startswith("cftoknoacct")


def _token_ok(auth_header):
    if not auth_header.startswith("Bearer "):
        return False
    token = auth_header[len("Bearer "):]
    return token in TOKENS or token.startswith("cftok")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, obj):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self, rec):
        with LOCK:
            REQUESTS.append(rec)

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        auth = self.headers.get("Authorization", "")
        if url.path == "/_mock/served":
            with LOCK:
                return self._send(200, list(SERVED))
        if url.path == "/_mock/requests":
            with LOCK:
                return self._send(200, list(REQUESTS))
        if url.path == "/_mock/rum_truth":  # which account each site really is in; never served to the add-on
            return self._send(200, {s["site_tag"]: s["_account"] for s in RUM_SITES})
        if url.path == "/_mock/zones":
            return self._send(200, {name: tag for name, tag, _ in ZONES})
        if url.path in ("/healthz", "/"):
            return self._send(200, {"ok": True})
        ok = _token_ok(auth)
        if url.path == "/client/v4/user/tokens/verify":
            self._record({"path": url.path, "auth_ok": ok})
            if not ok:
                return self._send(401, {"success": False, "errors": [{"code": 1000, "message": "Invalid API Token"}],
                                        "result": None})
            return self._send(200, {"success": True, "errors": [],
                                    "result": {"id": "mocktokenid", "status": "active"}})
        if url.path == "/client/v4/accounts":
            self._record({"path": url.path, "auth_ok": ok})
            if not ok:
                return self._send(403, {"success": False, "errors": [{"code": 9109, "message": "Unauthorized"}]})
            listed = _account_ok(auth) and not auth[len("Bearer "):].startswith("cftoknolist")
            result = [{"id": ACCOUNT, "name": "Mock account"}] if listed else []
            return self._send(200, {"success": True, "errors": [], "result": result,
                                    "result_info": {"page": 1, "per_page": 50, "count": len(result),
                                                    "total_count": len(result), "total_pages": 1}})
        m = re.match(r"^/client/v4/accounts/([^/]+)/rum/site_info/list$", url.path)
        if m:
            self._record({"path": "/client/v4/accounts/:id/rum/site_info/list", "auth_ok": ok, "account": m.group(1)})
            if not _account_ok(auth) or m.group(1) not in ACCOUNTS or m.group(1) in SITE_INFO_REFUSED:
                return self._send(403, {"success": False, "errors": [{"code": 10000,
                                                                       "message": "Authentication error"}]})
            sites = [{k: v for k, v in s.items() if not k.startswith("_")} for s in RUM_SITES
                     if s["_account"] == m.group(1)]
            return self._send(200, {"success": True, "errors": [], "result": sites,
                                    "result_info": {"page": 1, "per_page": 50, "count": len(sites),
                                                    "total_count": len(sites), "total_pages": 1}})
        if url.path == "/client/v4/zones":
            page = max(1, int((q.get("page") or ["1"])[0]))
            per = max(1, min(PAGE_CAP, int((q.get("per_page") or ["20"])[0])))
            self._record({"path": url.path, "auth_ok": ok, "page": page, "per_page": per})
            if not ok:
                return self._send(403, {"success": False, "errors": [{"code": 9109, "message": "Unauthorized"}]})
            total_pages = (len(ZONES) + per - 1) // per
            chunk = ZONES[(page - 1) * per: page * per]
            return self._send(200, {"success": True, "errors": [],
                                    "result": [{"id": tag, "name": name, "status": "active",
                                                "account": {"id": ZONE_ACCOUNT[name], "name": "Mock " + ZONE_ACCOUNT[name][:4]}}
                                               for name, tag, _ in chunk],
                                    "result_info": {"page": page, "per_page": per, "count": len(chunk),
                                                    "total_count": len(ZONES), "total_pages": total_pages}})
        self._send(404, {"success": False, "errors": [{"message": "not found"}]})

    def do_POST(self):
        url = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if url.path == "/_mock/reset":
            with LOCK:
                del SERVED[:]
                del REQUESTS[:]
            return self._send(200, {"ok": True})
        if url.path != "/client/v4/graphql":
            return self._send(404, {"success": False, "errors": [{"message": "not found"}]})
        auth = self.headers.get("Authorization", "")
        ok = _token_ok(auth)
        if not ok:
            self._record({"path": url.path, "auth_ok": False})
            return self._send(403, {"data": None, "errors": [{"message": "not authorised"}]})
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            return self._send(400, _error("body is not JSON"))
        resp, rec = graphql(body, auth)
        rec.update(path=url.path, auth_ok=True)
        self._record(rec)
        self._send(200, resp)


def start_server(port=0):
    """Start in a daemon thread; returns the server (server.server_address has the port)."""
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("MOCK_PORT", "8080"))), Handler).serve_forever()
