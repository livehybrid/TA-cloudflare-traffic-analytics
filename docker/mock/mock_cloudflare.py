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

FREE = {"httpRequests1hGroups": {"maxDuration": 3 * DAY, "notOlderThan": 3 * DAY + 3600},
        "httpRequestsAdaptiveGroups": {"maxDuration": DAY, "notOlderThan": DAY + 3600}}
PRO = {"httpRequests1hGroups": {"maxDuration": 3 * DAY, "notOlderThan": 7 * DAY + 3600},
       "httpRequestsAdaptiveGroups": {"maxDuration": DAY, "notOlderThan": 3 * DAY}}
# A narrow maxDuration (6 hours), so collecting needs many slices.
NARROW = {"httpRequests1hGroups": {"maxDuration": 6 * 3600, "notOlderThan": 2 * DAY},
          "httpRequestsAdaptiveGroups": {"maxDuration": 6 * 3600, "notOlderThan": DAY}}
ZONES = [  # name, tag, limits
    ("alpha.example", "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", FREE),
    ("bravo.example", "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", PRO),
    ("broken.example", "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5", FREE),
    ("charlie.example", "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3", NARROW),
    ("delta.example", "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4", FREE),
]
BROKEN = "broken.example"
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


def graphql(body, auth_header, now=None):
    """(response, request record) for one GraphQL POST."""
    now = now or datetime.now(timezone.utc)
    query = body.get("query") or ""
    v = body.get("variables") or {}
    kind = ("settings" if "settings{" in query.replace(" ", "") else
            "hourly" if "httpRequests1hGroups(" in query else
            "device" if "httpRequestsAdaptiveGroups(" in query else "unknown")
    tag = v.get("z")
    rec = {"kind": kind, "zone_tag": tag, "s": v.get("s"), "e": v.get("e")}
    m = re.search(r"zoneTag:\s*\$z", query)
    if not m or tag not in BY_TAG:
        return _error("zone '%s' does not exist or you do not have access" % tag), rec
    name, limits = BY_TAG[tag]
    rec["zone"] = name
    if kind == "settings":
        return {"data": {"viewer": {"zones": [{"settings": limits}]}}, "errors": None}, rec
    if kind not in ("hourly", "device"):
        return _error("unknown query"), rec
    if not ("datetime_geq:$s" in query.replace(" ", "") and "datetime_lt:$e" in query.replace(" ", "")):
        return _error("the mock needs datetime_geq and datetime_lt filters"), rec
    dataset = "httpRequests1hGroups" if kind == "hourly" else "httpRequestsAdaptiveGroups"
    try:
        start, end = _parse(v["s"]), _parse(v["e"])
    except (KeyError, ValueError):
        return _error("bad time variables"), rec
    lim = limits[dataset]
    if (end - start).total_seconds() > lim["maxDuration"]:
        return _error("cannot request a time range wider than %ds" % lim["maxDuration"]), rec
    # A minute of slack, as the add-on and the mock read their clocks moments apart.
    if start < now - timedelta(seconds=lim["notOlderThan"] + 60):
        return _error("cannot request data older than %ds" % lim["notOlderThan"]), rec
    if name == BROKEN and kind == "hourly":
        # Echo the credential, as some upstream errors do: the add-on must not log it.
        return _error("internal error for request authorised by '%s'" % auth_header), rec
    hours = _closed_hours(start, end, now)
    if kind == "hourly":
        groups = [hourly_group(name, h) for h in hours]
    else:
        groups = [r for h in hours for r in device_rows(name, h)]
    with LOCK:
        SERVED.extend({"zone": name, "dataset": kind, "hour": h.strftime(ISO)} for h in hours)
    return {"data": {"viewer": {"zones": [{dataset: groups}]}}, "errors": None}, rec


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
        if url.path == "/client/v4/zones":
            page = max(1, int((q.get("page") or ["1"])[0]))
            per = max(1, min(PAGE_CAP, int((q.get("per_page") or ["20"])[0])))
            self._record({"path": url.path, "auth_ok": ok, "page": page, "per_page": per})
            if not ok:
                return self._send(403, {"success": False, "errors": [{"code": 9109, "message": "Unauthorized"}]})
            total_pages = (len(ZONES) + per - 1) // per
            chunk = ZONES[(page - 1) * per: page * per]
            return self._send(200, {"success": True, "errors": [],
                                    "result": [{"id": tag, "name": name, "status": "active"} for name, tag, _ in chunk],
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
