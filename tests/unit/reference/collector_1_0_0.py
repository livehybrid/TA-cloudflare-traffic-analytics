# FROZEN COPY of package/bin/cloudflare_collector.py as released in 1.0.0 (commit 4fe7776, live on .222).
# tests/unit/test_defaults_1_0_0.py runs it beside the current collector. Never edit it.
"""Cloudflare traffic analytics: queries, event building and the per-zone run.

Kept free of Splunk imports (only requests) so it is unit tested on its own;
cloudflare_traffic_helper.py wires it to splunklib, solnlib and the KV store.
The code stays Python 3.9 compatible.

AGGREGATE COUNTS ONLY. No query asks Cloudflare for paths, hosts, query
strings, referrers, IP addresses, user agents or ASNs, so none of them can be
stored (they can carry codes and tokens). tests/unit/test_queries.py greps
every query for those fields.

Each closed hour is written once per zone, LAG_HOURS after it ends, tracked by
one checkpoint per input and zone, saved only after that zone's events are
written. A failing zone is logged and retried next run without holding up the
others. Each run reads the zone's own query limits (maxDuration, notOlderThan)
and slices its windows to fit them.

The API token is never logged: every message goes through Redactor, which
removes it, including from error text Cloudflare (or anything else) echoes.
"""
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests

DEFAULT_API_ORIGIN = "https://api.cloudflare.com"
API_PATH = "/client/v4"
API_BASE_FILE = "cloudflare_api_base"
FIRST_RUN_HOURS = 7 * 24
LAG_HOURS = 2
MAX_HOURS_PER_RUN = 7 * 24
ZONES_PER_PAGE = 50
TIMEOUT = 60
SOURCETYPE = "cloudflare:traffic:hourly"
ISO = "%Y-%m-%dT%H:%M:%SZ"

Q_SETTINGS = """query($z:String!){viewer{zones(filter:{zoneTag:$z}){settings{
  httpRequests1hGroups{maxDuration notOlderThan} httpRequestsAdaptiveGroups{maxDuration notOlderThan}}}}}"""
Q_HOURLY = """query($z:String!,$s:Time!,$e:Time!){viewer{zones(filter:{zoneTag:$z}){
  httpRequests1hGroups(limit:1000, orderBy:[datetime_ASC], filter:{datetime_geq:$s, datetime_lt:$e}){
    dimensions{datetime} uniq{uniques}
    sum{requests pageViews bytes cachedRequests cachedBytes threats encryptedRequests
        countryMap{clientCountryName requests threats bytes}
        responseStatusMap{edgeResponseStatus requests}
        browserMap{uaBrowserFamily pageViews}}
  }}}}"""
Q_DEVICE = """query($z:String!,$s:Time!,$e:Time!){viewer{zones(filter:{zoneTag:$z}){
  httpRequestsAdaptiveGroups(limit:10000, filter:{datetime_geq:$s, datetime_lt:$e}){
    count sum{visits edgeResponseBytes} dimensions{datetimeHour clientDeviceType}
  }}}}"""
QUERIES = {"Q_SETTINGS": Q_SETTINGS, "Q_HOURLY": Q_HOURLY, "Q_DEVICE": Q_DEVICE}

# The event schema is shared with the cloudflare_analytics app, so dashboards
# work over both during a migration. There is deliberately no field "source".
EVENT_FIELDS = ("hour", "site", "basis", "sampled", "dimension", "value", "requests", "page_views",
                "unique_visitors", "bytes", "cached_requests", "cached_bytes", "threats",
                "encrypted_requests", "visits", "id")


class CloudflareError(Exception):
    """An error from Cloudflare or the add-on's own checks; safe to log after redaction."""


# ---- API base (the mock-upstream seam) ----
def api_base(bin_dir=None):
    """The API base URL, e.g. https://api.cloudflare.com/client/v4.

    A `local/cloudflare_api_base` file in the app (one line, an http or https
    origin such as http://mock:8080) points the add-on somewhere else. The CI
    harness uses it for its mock Cloudflare; splunkd does not pass environment
    variables to modular inputs, so a file is the reliable seam. Anything that
    is not an http(s) URL with a host is refused rather than ignored.
    """
    bin_dir = bin_dir or os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(bin_dir, os.pardir, "local", API_BASE_FILE)
    try:
        with open(path) as fh:
            value = fh.read().strip()
    except OSError:
        value = ""
    if not value:
        return DEFAULT_API_ORIGIN + API_PATH
    return validate_api_origin(value) + API_PATH


def validate_api_origin(value):
    """The origin with no trailing slash, or CloudflareError if it is not http(s)."""
    parsed = urlparse(value.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise CloudflareError("local/%s must be an http or https URL, got scheme %r"
                              % (API_BASE_FILE, parsed.scheme))
    return value.strip().rstrip("/")


# ---- Logging without the token ----
class Redactor:
    """Wraps a logger; every message has the given secrets replaced before it is logged."""

    MASK = "<redacted>"

    def __init__(self, logger, *secrets):
        self.logger = logger
        self.secrets = [s for s in secrets if s]

    def redact(self, text):
        text = str(text)
        for s in self.secrets:
            text = text.replace(s, self.MASK)
        return text

    def _log(self, level, msg, *args):
        if args:
            msg = msg % args
        self.logger.log(level, self.redact(msg))

    def debug(self, msg, *args):
        self._log(10, msg, *args)

    def info(self, msg, *args):
        self._log(20, msg, *args)

    def warning(self, msg, *args):
        self._log(30, msg, *args)

    def error(self, msg, *args):
        self._log(40, msg, *args)


# ---- Pure functions ----
def iso(t):
    return t.strftime(ISO)


def parse_iso(text):
    return datetime.strptime(text, ISO).replace(tzinfo=timezone.utc)


def event_id(*parts):
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:16]


def hourly_events(site, groups):
    """Totals plus the exact country, status and browser maps of httpRequests1hGroups."""
    out = []
    for g in groups:
        hour = g["dimensions"]["datetime"]
        s = g["sum"]
        base = {"hour": hour, "site": site, "basis": "1h", "sampled": False}
        out.append(dict(base, dimension="total", value="all", requests=s["requests"],
                        page_views=s["pageViews"], unique_visitors=g["uniq"]["uniques"], bytes=s["bytes"],
                        cached_requests=s["cachedRequests"], cached_bytes=s["cachedBytes"],
                        threats=s["threats"], encrypted_requests=s["encryptedRequests"],
                        id=event_id(site, "total", hour)))
        for m in s.get("countryMap") or []:
            v = m["clientCountryName"]
            out.append(dict(base, dimension="country", value=v, requests=m["requests"], threats=m["threats"],
                            bytes=m["bytes"], id=event_id(site, "country", hour, v)))
        for m in s.get("responseStatusMap") or []:
            v = str(m["edgeResponseStatus"])
            out.append(dict(base, dimension="status", value=v, requests=m["requests"],
                            id=event_id(site, "status", hour, v)))
        for m in s.get("browserMap") or []:
            v = m["uaBrowserFamily"]
            out.append(dict(base, dimension="browser", value=v, page_views=m["pageViews"],
                            id=event_id(site, "browser", hour, v)))
    return out


def device_events(site, groups):
    """httpRequestsAdaptiveGroups rows summed per hour and device type (Cloudflare's sampled estimate)."""
    agg = {}
    for g in groups:
        d = g["dimensions"]
        key = (d["datetimeHour"], d.get("clientDeviceType") or "unknown")
        a = agg.setdefault(key, [0, 0, 0])
        a[0] += g["count"]
        a[1] += g["sum"]["visits"]
        a[2] += g["sum"]["edgeResponseBytes"]
    return [{"hour": h, "site": site, "basis": "adaptive", "sampled": True, "dimension": "device", "value": v,
             "requests": r, "visits": vis, "bytes": b, "id": event_id(site, "device", h, v)}
            for (h, v), (r, vis, b) in sorted(agg.items())]


def event_json(event):
    """One event as compact JSON with "hour" first (props.conf reads the timestamp from it)."""
    ordered = {"hour": event["hour"]}
    ordered.update((k, v) for k, v in event.items() if k != "hour")
    return json.dumps(ordered, separators=(",", ":"))


def hours_to_fetch(last_done, now):
    """Closed hours not yet written for a zone: (start, end), or None."""
    end = (now - timedelta(hours=LAG_HOURS)).replace(minute=0, second=0, microsecond=0)
    start = last_done + timedelta(hours=1) if last_done else end - timedelta(hours=FIRST_RUN_HOURS)
    start = max(start, end - timedelta(hours=MAX_HOURS_PER_RUN))
    return (start, end) if start < end else None


def slices(start, end, max_duration_s, not_older_than_s, now, cap_h=24):
    """Hour-aligned windows covering [start, end) that the dataset allows."""
    oldest = now - timedelta(seconds=not_older_than_s)
    floor = oldest.replace(minute=0, second=0, microsecond=0)
    oldest = floor + timedelta(hours=1) if oldest > floor else floor
    s = max(start, oldest)
    step = timedelta(hours=max(1, min(cap_h, int(max_duration_s // 3600))))
    out = []
    while s < end:
        e = min(s + step, end)
        out.append((s, e))
        s = e
    return out


def parse_zones(text):
    """The zones field: names separated by commas or spaces, lower-cased and unique, or ["*"]."""
    seen = []
    for z in (text or "").replace(",", " ").split():
        z = z.strip().lower()
        if z and z not in seen:
            seen.append(z)
    return ["*"] if "*" in seen else seen


def checkpoint_key(input_name, site):
    """KV store key for one input and zone, with no '/' in it.

    A Splunk 10.6 maintenance release answers 404 when a KV store document whose _key contains
    '://' is read by id (the write succeeds), so a key built from the input
    name 'cloudflare_traffic://x' would be saved and never read back.
    """
    return "{}__{}".format(input_name.replace("://", "__"), site).replace("/", "_")


# ---- Cloudflare I/O ----
class CloudflareClient:
    def __init__(self, token, base=None, session=None, timeout=TIMEOUT):
        self.token = (token or "").strip()
        if not self.token:
            raise CloudflareError("the account has no API token")
        self.base = (base or api_base()).rstrip("/")
        self.session = session or requests.Session()
        self.timeout = timeout

    def _headers(self):
        return {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}

    def _json(self, response):
        try:
            data = response.json()
        except ValueError:
            raise CloudflareError("HTTP %s with a body that is not JSON" % response.status_code) from None
        if response.status_code >= 400 and not (isinstance(data, dict) and data.get("errors")):
            raise CloudflareError("HTTP %s" % response.status_code)
        return data

    @staticmethod
    def _messages(errors):
        return "; ".join(str((e or {}).get("message", "?")) for e in errors)[:300]

    def get(self, path):
        response = self.session.get(self.base + path, headers=self._headers(), timeout=self.timeout)
        data = self._json(response)
        if not data.get("success", response.status_code < 400):
            raise CloudflareError("HTTP %s: %s" % (response.status_code, self._messages(data.get("errors") or [])))
        return data

    def zones(self):
        """{zone name: zone tag} for every zone the token can see, following every page."""
        tags, page = {}, 1
        while True:
            data = self.get("/zones?per_page=%d&page=%d" % (ZONES_PER_PAGE, page))
            for z in data.get("result") or []:
                tags[z["name"].lower()] = z["id"]
            info = data.get("result_info") or {}
            if page >= (info.get("total_pages") or 1):
                return tags
            page += 1

    def verify(self):
        """The token's status from /user/tokens/verify ("active" when it can be used)."""
        data = self.get("/user/tokens/verify")
        return str((data.get("result") or {}).get("status", ""))

    def gql(self, query, zone, start=None, end=None):
        variables = {"z": zone}
        if start is not None:
            variables.update(s=iso(start), e=iso(end))
        response = self.session.post(self.base + "/graphql", headers=self._headers(), timeout=self.timeout,
                                     data=json.dumps({"query": query, "variables": variables}))
        data = self._json(response)
        if data.get("errors"):
            raise CloudflareError("GraphQL: " + self._messages(data["errors"]))
        zones = ((data.get("data") or {}).get("viewer") or {}).get("zones") or []
        return next(iter(zones[0].values())) if zones else []


def verify_token(token, base=None, session=None):
    """None if the token is active, else a message for the Configuration page. Never includes the token."""
    try:
        status = CloudflareClient(token, base, session=session, timeout=30).verify()
    except (CloudflareError, requests.RequestException) as exc:
        return Redactor(None, token).redact("Cloudflare did not accept the token: %s" % exc)
    if status != "active":
        return "The token is not active (Cloudflare says %r)." % status
    return None


def collect_zone(client, site, tag, start, end, now, include_device=True):
    limits = client.gql(Q_SETTINGS, tag)
    if isinstance(limits, list):
        limits = limits[0] if limits else {}
    t, a = limits.get("httpRequests1hGroups"), limits.get("httpRequestsAdaptiveGroups")
    if not t or (include_device and not a):
        raise CloudflareError("no query limits returned; is the token scoped to this zone?")
    events = []
    for s, e in slices(start, end, t["maxDuration"], t["notOlderThan"], now):
        events += hourly_events(site, client.gql(Q_HOURLY, tag, s, e))
    if include_device:
        for s, e in slices(start, end, a["maxDuration"], a["notOlderThan"], now, cap_h=24):
            events += device_events(site, client.gql(Q_DEVICE, tag, s, e))
    return events


def run_input(client, input_name, zones_text, include_device, checkpoints, write, log, now=None):
    """Collect every zone of one input. Returns (zones done, zones failed).

    checkpoints: get(key) -> str or None, and set(key, str).
    write(events): writes the events and flushes them; the zone's checkpoint
    is saved only after it returns, so an interrupted run re-reads the hour
    rather than losing it.
    """
    wanted = parse_zones(zones_text)
    if not wanted:
        log.warning("input=%s has no zones", input_name)
        return 0, 0
    visible = client.zones()
    sites = sorted(visible) if wanted == ["*"] else wanted
    done = failed = 0
    for site in sites:
        try:
            if site not in visible:
                raise CloudflareError("zone not visible to the token")
            key = checkpoint_key(input_name, site)
            last = checkpoints.get(key)
            now_ = now or datetime.now(timezone.utc)
            window = hours_to_fetch(parse_iso(last) if last else None, now_)
            if not window:
                log.debug("input=%s zone=%s nothing new", input_name, site)
                continue
            start, end = window
            events = collect_zone(client, site, visible[site], start, end, now_, include_device)
            write(events)
            checkpoints.set(key, iso(end - timedelta(hours=1)))
            done += 1
            log.info("input=%s zone=%s wrote %d events for %s to %s", input_name, site, len(events),
                     iso(start), iso(end))
        except Exception as exc:  # one zone failing must not stop the others
            failed += 1
            log.error("input=%s zone=%s failed: %s: %s", input_name, site, type(exc).__name__, str(exc)[:300])
    return done, failed
