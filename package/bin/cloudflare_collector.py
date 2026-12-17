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

import cloudflare_datasets as cd
import cloudflare_sanitise as cs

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
  httpRequests1hGroups{enabled maxDuration notOlderThan} httpRequestsAdaptiveGroups{enabled maxDuration notOlderThan}}}}}"""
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
    """One event as compact JSON with its time first: "hour" for the 1.0.0 sourcetype, "period_start" for the
    others (props.conf reads the timestamp from it)."""
    first = "hour" if "hour" in event else "period_start"
    ordered = {first: event[first]}
    ordered.update((k, v) for k, v in event.items() if k != first)
    return json.dumps(ordered, separators=(",", ":"))


def hours_to_fetch(last_done, now, first_run_hours=FIRST_RUN_HOURS):
    """Closed hours not yet written for a zone: (start, end), or None."""
    end = (now - timedelta(hours=LAG_HOURS)).replace(minute=0, second=0, microsecond=0)
    start = last_done + timedelta(hours=1) if last_done else end - timedelta(hours=first_run_hours)
    start = max(start, end - timedelta(hours=max(MAX_HOURS_PER_RUN, first_run_hours)))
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

    def graphql(self, query, variables, scope="zones"):
        """The first dataset node under viewer.<scope>[0], or [] (scope: zones or accounts)."""
        response = self.session.post(self.base + "/graphql", headers=self._headers(), timeout=self.timeout,
                                     data=json.dumps({"query": query, "variables": variables}))
        data = self._json(response)
        if data.get("errors"):
            raise CloudflareError("GraphQL: " + self._messages(data["errors"]))
        nodes = ((data.get("data") or {}).get("viewer") or {}).get(scope) or []
        return next(iter(nodes[0].values())) if nodes else []

    def gql(self, query, zone, start=None, end=None):
        variables = {"z": zone}
        if start is not None:
            variables.update(s=iso(start), e=iso(end))
        return self.graphql(query, variables, "zones")

    def rum(self, query, account, site_tag, start, end):
        return self.graphql(query, {"a": account, "t": site_tag, "s": iso(start), "e": iso(end)}, "accounts")

    def accounts(self):
        """[account id] the token can see (needs an account-level permission)."""
        data = self.get("/accounts?per_page=50")
        return [a["id"] for a in data.get("result") or [] if a.get("id")]

    def rum_sites(self, account):
        """Web Analytics sites of an account (/accounts/{id}/rum/site_info/list), every page."""
        out, page = [], 1
        while True:
            data = self.get("/accounts/%s/rum/site_info/list?per_page=50&page=%d" % (account, page))
            out += data.get("result") or []
            info = data.get("result_info") or {}
            if page >= (info.get("total_pages") or 1):
                return out
            page += 1


def verify_token(token, base=None, session=None):
    """None if the token is active, else a message for the Configuration page. Never includes the token."""
    try:
        status = CloudflareClient(token, base, session=session, timeout=30).verify()
    except (CloudflareError, requests.RequestException) as exc:
        return Redactor(None, token).redact("Cloudflare did not accept the token: %s" % exc)
    if status != "active":
        return "The token is not active (Cloudflare says %r)." % status
    return None


# ---- Input options (1.1.0). A stanza saved by 1.0.0 has none of the new keys. ----
DEFAULTS = {
    "include_totals": True, "include_exact_dimensions": True, "include_device": True,
    "include_request_details": False, "include_paths": False, "include_path_host": False,
    "include_rum_pageload": False, "include_rum_referer_path": False, "include_rum_performance": False,
    "include_availability": False,
    "granularity": "hour", "lookback_days": 7, "top_n_paths": 100,
    "path_include_regex": "", "path_exclude_regex": "", "rum_account_tag": "", "rum_site_tags": "",
}
SET_LABELS = {
    "include_totals": "Zone hourly totals", "include_exact_dimensions": "Exact dimensions",
    "include_device": "Sampled device breakdown", "include_request_details": "Request details",
    "include_paths": "Per-path requests", "include_rum_pageload": "Web Analytics page views",
    "include_rum_performance": "Web Analytics performance and Core Web Vitals",
}


def _truthy(value, default):
    if value is None or str(value).strip() == "":
        return default
    return str(value).strip().lower() in ("1", "true", "t", "yes", "y")


class Options:
    def __init__(self, **kw):
        for k, v in DEFAULTS.items():
            setattr(self, k, kw.get(k, v))

    @classmethod
    def from_stanza(cls, item):
        """Options from an input stanza (strings, as splunkd passes them); missing keys take the 1.0.0 defaults."""
        item = item or {}
        kw = {}
        for k, v in DEFAULTS.items():
            raw = item.get(k)
            if isinstance(v, bool):
                kw[k] = _truthy(raw, v)
            elif isinstance(v, int):
                try:
                    kw[k] = int(str(raw).strip()) if raw not in (None, "") else v
                except ValueError:
                    kw[k] = v
            else:
                kw[k] = str(raw).strip() if raw not in (None,) else v
        if kw["granularity"] not in ("hour", "15m", "day"):
            kw["granularity"] = "hour"
        kw["lookback_days"] = max(1, min(kw["lookback_days"], 90))
        kw["top_n_paths"] = max(1, min(kw["top_n_paths"], 1000))
        return cls(**kw)

    @property
    def legacy(self):
        return self.include_totals or self.include_exact_dimensions or self.include_device

    @property
    def any_rum(self):
        return self.include_rum_pageload or self.include_rum_performance

    def first_run_hours(self):
        return self.lookback_days * 24


def _as_options(value):
    return value if isinstance(value, Options) else Options(include_device=bool(value))


def zone_settings(client, tag):
    limits = client.gql(Q_SETTINGS, tag)
    if isinstance(limits, list):
        limits = limits[0] if limits else {}
    return limits or {}


def _usable(settings):
    """(available, reason) for one dataset's settings node."""
    if not settings:
        return False, "not returned for this zone or account (plan or token)"
    if settings.get("enabled") is False:
        return False, "not enabled on this plan"
    return True, "available"


def collect_zone(client, site, tag, start, end, now, include_device=True, limits=None, options=None, log=None):
    """The legacy (1.0.0) sets for one zone: hourly totals and exact maps, and the sampled device breakdown."""
    options = options or Options(include_device=include_device)
    limits = limits if limits is not None else zone_settings(client, tag)
    t, a = limits.get("httpRequests1hGroups"), limits.get("httpRequestsAdaptiveGroups")
    if not t or (options.include_device and not a):
        raise CloudflareError("no query limits returned; is the token scoped to this zone?")
    events = []
    if options.include_totals or options.include_exact_dimensions:
        if _usable(t)[0]:
            for s, e in slices(start, end, t["maxDuration"], t["notOlderThan"], now):
                for ev in hourly_events(site, client.gql(Q_HOURLY, tag, s, e)):
                    is_total = ev["dimension"] == "total"
                    if (is_total and options.include_totals) or (not is_total and options.include_exact_dimensions):
                        events.append(ev)
        elif log:
            log.info("zone=%s dataset=httpRequests1hGroups skipped: %s", site, _usable(t)[1])
    if options.include_device:
        if _usable(a)[0]:
            for s, e in slices(start, end, a["maxDuration"], a["notOlderThan"], now, cap_h=24):
                events += device_events(site, client.gql(Q_DEVICE, tag, s, e))
        elif log:
            log.info("zone=%s dataset=httpRequestsAdaptiveGroups (device) skipped: %s", site, _usable(a)[1])
    return events


def _set_window(checkpoints, key, now, options):
    last = checkpoints.get(key)
    return cd.window(parse_iso(last) if last else None, now, options.granularity, options.lookback_days)


def _zone_new_sets(client, input_name, site, tag, limits, options, checkpoints, write, log, now, include, exclude):
    """Request details and per-path requests for one zone; each set is isolated and checkpointed on its own."""
    failed = 0
    a = limits.get("httpRequestsAdaptiveGroups")
    for flag, name in (("include_request_details", "request_details"), ("include_paths", "paths")):
        if not getattr(options, flag):
            continue
        try:
            ok, reason = _usable(a)
            if not ok:
                log.info("zone=%s dataset=httpRequestsAdaptiveGroups (%s) skipped: %s", site, name, reason)
                continue
            key = checkpoint_key(input_name, site) + "__" + name
            win = _set_window(checkpoints, key, now, options)
            if not win:
                continue
            start, end = win
            events = []
            for s, e in cd.slices(start, end, a["maxDuration"], a["notOlderThan"], now, options.granularity):
                if name == "request_details":
                    for dim in cd.DETAIL_DIMENSIONS:
                        events += cd.detail_events(site, options.granularity, dim,
                                                   client.gql(cd.detail_query(dim, options.granularity), tag, s, e))
                else:
                    rows = client.gql(cd.paths_query(options.granularity, options.include_path_host), tag, s, e)
                    totals = client.gql(cd.path_totals_query(options.granularity), tag, s, e)
                    events += cd.path_events(site, options.granularity, rows, totals, options.top_n_paths,
                                             include, exclude, options.include_path_host)
            write(events, cd.SOURCETYPES[name])
            step = timedelta(seconds=cd.period_seconds(options.granularity))
            checkpoints.set(key, iso(end - step))
            log.info("input=%s zone=%s set=%s wrote %d events for %s to %s", input_name, site, name, len(events),
                     iso(start), iso(end))
        except Exception as exc:  # one set failing must not stop the others
            failed += 1
            log.error("input=%s zone=%s set=%s failed: %s: %s", input_name, site, name, type(exc).__name__,
                      str(exc)[:300])
    return failed


def _availability(site, limits, options, now):
    out = []
    t, a = limits.get("httpRequests1hGroups"), limits.get("httpRequestsAdaptiveGroups")
    for flag, ds in (("include_totals", t), ("include_exact_dimensions", t), ("include_device", a),
                     ("include_request_details", a), ("include_paths", a)):
        if getattr(options, flag):
            ok, reason = _usable(ds)
            name = "httpRequests1hGroups" if ds is t else "httpRequestsAdaptiveGroups"
            out.append(cd.availability_event(site, name, flag[len("include_"):], ok, reason, ds, now))
    return out


def run_input(client, input_name, zones_text, options, checkpoints, write, log, now=None):
    """Collect every zone of one input. Returns (zones done, zones failed).

    options: an Options (or, as in 1.0.0, a bool for the device breakdown).
    checkpoints: get(key) -> str or None, and set(key, str).
    write(events[, sourcetype]): writes the events and flushes them; a
    checkpoint is saved only after it returns, so an interrupted run re-reads
    the period rather than losing it.
    """
    options = _as_options(options)
    include = cs.compile_filter(options.path_include_regex)
    exclude = cs.compile_filter(options.path_exclude_regex)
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
            now_ = now or datetime.now(timezone.utc)
            key = checkpoint_key(input_name, site)
            window = None
            if options.legacy:
                last = checkpoints.get(key)
                window = hours_to_fetch(parse_iso(last) if last else None, now_, options.first_run_hours())
            new_work = any(_set_window(checkpoints, checkpoint_key(input_name, site) + "__" + n, now_, options)
                           for f, n in (("include_request_details", "request_details"), ("include_paths", "paths"))
                           if getattr(options, f))
            if not window and not new_work and not options.include_availability:
                log.debug("input=%s zone=%s nothing new", input_name, site)
                continue
            limits = zone_settings(client, visible[site])
            if options.include_availability:
                write(_availability(site, limits, options, now_), cd.SOURCETYPES["availability"])
            if window:
                start, end = window
                events = collect_zone(client, site, visible[site], start, end, now_, limits=limits, options=options,
                                      log=log)
                write(events)
                checkpoints.set(key, iso(end - timedelta(hours=1)))
                done += 1
                log.info("input=%s zone=%s wrote %d events for %s to %s", input_name, site, len(events),
                         iso(start), iso(end))
            failed += _zone_new_sets(client, input_name, site, visible[site], limits, options, checkpoints, write,
                                     log, now_, include, exclude)
        except Exception as exc:  # one zone failing must not stop the others
            failed += 1
            log.error("input=%s zone=%s failed: %s: %s", input_name, site, type(exc).__name__, str(exc)[:300])
    if options.any_rum:
        failed += run_rum(client, input_name, [s for s in sites if s in visible], visible, options, checkpoints,
                          write, log, now or datetime.now(timezone.utc), include, exclude)
    return done, failed


# ---- Web Analytics (RUM), account scoped ----
def _explicit_sites(options):
    """[(zone or tag, site tag)] from rum_site_tags: "tag" or "zone=tag", comma separated."""
    out = []
    for part in (options.rum_site_tags or "").replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        zone, _, tag = part.rpartition("=")
        out.append((zone.lower() or tag, tag))
    return out


def discover_rum(client, sites, visible, options, log):
    """(account, [(zone, site tag)], reason). reason is None on success, else why Web Analytics is unavailable."""
    account = (options.rum_account_tag or "").strip()
    explicit = _explicit_sites(options)
    try:
        if not account:
            accounts = client.accounts()
            if not accounts:
                return None, [], ("the token cannot see any account; Web Analytics needs the permission "
                                  "Account > Account Analytics > Read")
            account = accounts[0]
        if explicit:
            return account, [(z, t) for z, t in explicit if z in sites or z == t], None
        found = []
        for a in ([account] if options.rum_account_tag else client.accounts()):
            for zone, tag, _host in cd.map_rum_sites(client.rum_sites(a), {z: visible[z] for z in sites}):
                found.append((zone, tag, a))
        if found:
            account = found[0][2]
        return account, [(z, t) for z, t, a in found if a == account], None
    except (CloudflareError, requests.RequestException) as exc:
        return None, [], "Web Analytics discovery failed: %s" % str(exc)[:200]


def run_rum(client, input_name, sites, visible, options, checkpoints, write, log, now, include, exclude):
    """The Web Analytics sets. Never raises: a missing permission or a failing site is logged and counted."""
    failed = 0
    wanted = [(f, n) for f, n in (("include_rum_pageload", "rum_pageload"),
                                  ("include_rum_performance", "rum_performance")) if getattr(options, f)]
    account, rum_sites, reason = discover_rum(client, sites, visible, options, log)
    if reason:
        log.warning("input=%s Web Analytics unavailable: %s", input_name, reason)
        if options.include_availability:
            write([cd.availability_event(z, ds, n, False, reason, None, now, scope="account")
                   for z in sites for f, n in wanted for ds in _rum_datasets(n)], cd.SOURCETYPES["availability"])
        return 0
    try:
        acct = client.graphql(cd.Q_ACCOUNT_SETTINGS, {"a": account}, "accounts") or {}
    except Exception as exc:
        log.warning("input=%s Web Analytics settings could not be read: %s", input_name, str(exc)[:200])
        return 1
    with_site = {z for z, _ in rum_sites}
    for z in sites:
        if z not in with_site:
            log.info("zone=%s Web Analytics skipped: no Web Analytics site for this zone", z)
            if options.include_availability:
                write([cd.availability_event(z, ds, n, False, "Web Analytics not enabled for this zone", None, now,
                                             scope="account") for f, n in wanted for ds in _rum_datasets(n)],
                      cd.SOURCETYPES["availability"])
    for zone, tag in rum_sites:
        for flag, name in wanted:
            for ds in _rum_datasets(name):
                ok, why = _usable(acct.get(ds))
                if options.include_availability:
                    write([cd.availability_event(zone, ds, name, ok, why, acct.get(ds), now, scope="account")],
                          cd.SOURCETYPES["availability"])
                if not ok:
                    log.info("zone=%s dataset=%s skipped: %s", zone, ds, why)
                    continue
                try:
                    failed += _rum_set(client, input_name, zone, tag, account, ds, acct[ds], options, checkpoints,
                                       write, log, now, include, exclude)
                except Exception as exc:
                    failed += 1
                    log.error("input=%s zone=%s dataset=%s failed: %s: %s", input_name, zone, ds,
                              type(exc).__name__, str(exc)[:300])
    return failed


def _rum_datasets(name):
    return [cd.RUM_PAGELOAD] if name == "rum_pageload" else [cd.RUM_PERFORMANCE, cd.RUM_VITALS]


def _rum_set(client, input_name, zone, tag, account, ds, settings, options, checkpoints, write, log, now, include,
             exclude):
    key = "{}__rum__{}__{}".format(input_name.replace("://", "__"), tag, ds).replace("/", "_")
    win = _set_window(checkpoints, key, now, options)
    if not win:
        return 0
    start, end = win
    g = options.granularity
    events = []
    for s, e in cd.slices(start, end, settings["maxDuration"], settings["notOlderThan"], now, g):
        if ds == cd.RUM_PAGELOAD:
            totals = client.rum(cd.rum_pageload_totals_query(g), account, tag, s, e)
            for dim in cd.RUM_PAGELOAD_DIMENSIONS:
                rows = client.rum(cd.rum_pageload_query(dim, g, options.include_rum_referer_path), account, tag, s, e)
                events += cd.rum_pageload_events(zone, tag, g, dim, rows, totals, options.top_n_paths,
                                                 options.include_rum_referer_path, include, exclude)
        else:
            dataset = "rum_performance" if ds == cd.RUM_PERFORMANCE else "rum_web_vitals"
            q = cd.rum_performance_query if ds == cd.RUM_PERFORMANCE else cd.rum_vitals_query
            events += cd.rum_timing_events(zone, tag, g, dataset, client.rum(q(g, False), account, tag, s, e),
                                           options.top_n_paths, per_path=False)
            events += cd.rum_timing_events(zone, tag, g, dataset, client.rum(q(g, True), account, tag, s, e),
                                           options.top_n_paths, include, exclude, per_path=True)
    write(events, cd.SOURCETYPES["rum_pageload" if ds == cd.RUM_PAGELOAD else "rum_performance"])
    checkpoints.set(key, iso(end - timedelta(seconds=cd.period_seconds(g))))
    log.info("input=%s zone=%s dataset=%s wrote %d events for %s to %s", input_name, zone, ds, len(events),
             iso(start), iso(end))
    return 0


# ---- Save-time check (the input page's validator) ----
def check_availability(client, zones_text, options, max_zones=50):
    """Messages for each ticked 1.1.0 data set that NO chosen zone can provide; [] when all are fine.

    Raises CloudflareError or requests exceptions when Cloudflare cannot be asked;
    the caller then warns instead of refusing.
    """
    zone_sets = [f for f in ("include_request_details", "include_paths") if getattr(options, f)]
    rum_sets = [f for f in ("include_rum_pageload", "include_rum_performance") if getattr(options, f)]
    if not zone_sets and not rum_sets:
        return []  # only 1.0.0 sets: nothing to ask Cloudflare
    wanted = parse_zones(zones_text)
    visible = client.zones()
    sites = (sorted(visible) if wanted == ["*"] else wanted)[:max_zones]
    reasons = {}  # set flag -> {zone: reason}
    provided = {}  # set flag -> [zones]
    # Only the 1.1.0 sets are checked: an input that 1.0.0 accepted must still save.
    for site in sites if zone_sets else []:
        if site not in visible:
            for f in zone_sets:
                reasons.setdefault(f, {})[site] = "zone not visible to the token"
            continue
        limits = zone_settings(client, visible[site])
        a = limits.get("httpRequestsAdaptiveGroups")
        for f in zone_sets:
            ok, why = _usable(a)
            if ok:
                provided.setdefault(f, []).append(site)
            else:
                reasons.setdefault(f, {})[site] = why
    if rum_sets:
        seen = [s for s in sites if s in visible]
        account, rum_sites, reason = discover_rum(client, seen, visible, options, None)
        if reason:
            for f in rum_sets:
                reasons[f] = {s: reason for s in sites}
        else:
            acct = client.graphql(cd.Q_ACCOUNT_SETTINGS, {"a": account}, "accounts") or {}
            with_site = {z for z, _ in rum_sites}
            for f in rum_sets:
                name = "rum_pageload" if f == "include_rum_pageload" else "rum_performance"
                for site in sites:
                    if site not in with_site:
                        reasons.setdefault(f, {})[site] = "Web Analytics not enabled"
                        continue
                    bad = [why for ok, why in (_usable(acct.get(ds)) for ds in _rum_datasets(name)) if not ok]
                    if bad:
                        reasons.setdefault(f, {})[site] = bad[0]
                    else:
                        provided.setdefault(f, []).append(site)
    out = []
    for f in zone_sets + rum_sets:
        if not provided.get(f):
            detail = ", ".join("%s (%s)" % (z, r) for z, r in sorted(reasons.get(f, {}).items())) or "no zones"
            out.append("%s: not available for %s" % (SET_LABELS[f], detail))
    return out
