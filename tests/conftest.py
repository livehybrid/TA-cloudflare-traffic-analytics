"""
Shared fixtures for the TA-cloudflare-traffic-analytics integration suite.

Backend-agnostic: everything talks to the Splunk management API over stdlib
urllib, so the only dependency is pytest. The mock Cloudflare tests need the
docker harness (the mock runs beside Splunk); the rest run against any Splunk
by changing SPLUNK_MGMT_URL.

Environment (defaults suit the docker harness):
  SPLUNK_MGMT_URL   management API base   (default https://127.0.0.1:8089)
  SPLUNK_USER       admin user            (default admin)
  SPLUNK_PASSWORD   admin password        (default Changeme1!)
  SPLUNK_CONTAINER  container name for     (default ta_cloudflare_splunk)
                    `docker exec` smokes  (unused off the docker backend)
"""
from __future__ import annotations

import base64
import json
import os
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest

MGMT = os.environ.get("SPLUNK_MGMT_URL", "https://127.0.0.1:8089").rstrip("/")
USER = os.environ.get("SPLUNK_USER", "admin")
PW = os.environ.get("SPLUNK_PASSWORD", "Changeme1!")
CONTAINER = os.environ.get("SPLUNK_CONTAINER", "ta_cloudflare_splunk")
APP = "TA-cloudflare-traffic-analytics"

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE
_AUTH = "Basic " + base64.b64encode(f"{USER}:{PW}".encode()).decode()


class Splunk:
    """Minimal management-API client (urllib, JSON output_mode)."""

    def request(self, method, path, data=None, params=None):
        url = MGMT + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        body = urllib.parse.urlencode(data).encode() if data else None
        req = urllib.request.Request(url, data=body, method=method)
        req.add_header("Authorization", _AUTH)
        try:
            with urllib.request.urlopen(req, context=_CTX, timeout=90) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

    def request_json(self, method, path, body):
        """Send a JSON body (the KV store data endpoints need one)."""
        req = urllib.request.Request(MGMT + path, data=body.encode(), method=method)
        req.add_header("Authorization", _AUTH)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, context=_CTX, timeout=90) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")

    def get_json(self, path, **params):
        params.setdefault("output_mode", "json")
        status, body = self.request("GET", path, params=params)
        assert status == 200, f"GET {path} -> {status}: {body[:400]}"
        return json.loads(body)

    def entries(self, path, **params):
        """Return the .entry list of a collection endpoint (unpaginated).

        Splunk collection endpoints default to count=30; on a shared dev
        instance with many apps the entries under test can fall off the first
        page and vanish silently. count=0 returns everything.
        """
        params.setdefault("count", 0)
        return self.get_json(path, **params).get("entry", [])

    def search(self, spl, earliest="-7d", latest="now", count=100):
        """Blocking oneshot search -> list of result dicts."""
        if not spl.lstrip().startswith("|") and not spl.lstrip().lower().startswith("search"):
            spl = "search " + spl
        status, body = self.request(
            "POST",
            "/services/search/jobs/oneshot",
            data={
                "search": spl,
                "output_mode": "json",
                "earliest_time": earliest,
                "latest_time": latest,
                "count": count,
            },
        )
        assert status == 200, f"oneshot search -> {status}: {body[:400]}"
        return json.loads(body).get("results", [])


def docker_exec(*cmd, timeout=180):
    """Run a command inside the Splunk container. Returns (rc, stdout, stderr).

    Only meaningful on the docker/portainer backends where CONTAINER is a real
    container reachable from this host. Skips cleanly elsewhere.

    Runs as the `splunk` user: modular-input scripts opened via `splunk cmd
    python ... --scheme` import solnlib, which opens $SPLUNK_HOME/var/log/
    python.log at import. Only the splunk user owns that path, so a bare
    `docker exec` (image build-time user) dies with PermissionError before
    emitting any scheme.
    """
    full = ["docker", "exec", "-u", "splunk", CONTAINER, *cmd]
    p = subprocess.run(full, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


@pytest.fixture(scope="session")
def splunk():
    """A ready Splunk client; blocks until the management API answers."""
    c = Splunk()
    deadline = time.time() + 300
    last = "no attempt"
    while time.time() < deadline:
        try:
            status, body = c.request("GET", "/services/server/info", params={"output_mode": "json"})
            if status == 200:
                return c
            last = f"{status}: {body[:200]}"
        except Exception as exc:  # connection refused while Splunk boots
            last = repr(exc)
        time.sleep(5)
    pytest.fail(f"Splunk management API not ready at {MGMT} within 300s (last: {last})")


# --- Required live tests -------------------------------------------------
# A live test that skips (missing key, unreachable upstream, missing mock) is
# green in CI, so a lost secret or an upstream outage would hide behind a pass.
# Jobs that are meant to exercise the real thing set REQUIRE_LIVE to a
# comma-separated list of node-id substrings; any matching test that skips is
# reported as a failure instead, with its skip reason.
import os as _live_os

import pytest as _live_pytest

_REQUIRE_LIVE = [p.strip() for p in _live_os.environ.get("REQUIRE_LIVE", "").split(",") if p.strip()]


@_live_pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    if rep.skipped and _REQUIRE_LIVE and any(p in item.nodeid for p in _REQUIRE_LIVE):
        reason = rep.longrepr[2] if isinstance(rep.longrepr, tuple) else str(rep.longrepr)
        rep.outcome = "failed"
        rep.longrepr = f"REQUIRED LIVE TEST SKIPPED (REQUIRE_LIVE set): {reason}"


# --- The mock Cloudflare run, shared by the integration modules -----------
import uuid as _uuid

MOCK = os.environ.get("MOCK_URL", "http://127.0.0.1:8080").rstrip("/")
NS = f"/servicesNS/nobody/{APP}"
REST_ROOT = "ta_cloudflare_traffic_analytics"
INDEX = "cloudflare"  # the macro's default, so the dashboards see these events
GOOD_ZONES = ["alpha.example", "bravo.example", "charlie.example", "delta.example", "echo.example"]
RUM_ZONES = ["alpha.example", "bravo.example"]  # the zones with a Web Analytics site in the mock
NO_ADAPTIVE_ZONE = "echo.example"  # its plan has no adaptive dataset
BROKEN_ZONE = "broken.example"


# The full input: every 1.1.0 set on, every 1.0.0 set off.
FULL = {"zones": "*", "interval": "30", "index": INDEX, "include_totals": "0", "include_exact_dimensions": "0",
        "include_device": "0", "include_request_details": "1", "include_paths": "1", "include_path_host": "1",
        "include_rum_pageload": "1", "include_rum_referer_path": "1", "include_rum_performance": "1",
        "include_availability": "1", "granularity": "hour", "lookback_days": "2", "top_n_paths": "5"}
NEW_SOURCETYPES = ["cloudflare:traffic:dimensions", "cloudflare:traffic:paths", "cloudflare:rum:pageload",
                   "cloudflare:rum:performance", "cloudflare:availability"]


def mock_get(path):
    with urllib.request.urlopen(MOCK + path, timeout=15) as r:
        return json.load(r)


def mock_served(zone=None, dataset="hourly"):
    return sorted({r["hour"] for r in mock_get("/_mock/served")
                   if (zone is None or r["zone"] == zone) and r["dataset"] == dataset})


class Traffic:
    """One account and one input (zones = *) against the mock, set up once per session."""

    def __init__(self, splunk):
        self.splunk = splunk
        # Unique per run, letters and digits only, so a search for it is one exact term.
        self.token = "cftok" + _uuid.uuid4().hex
        self.account = "cfmock"
        self.input = "cfmock_all"  # 1.0.0 keys only: the upgrade-style input
        self.full = "cfmock_full"  # every 1.1.0 set on, the 1.0.0 sets off

    def setup(self):
        s = self.splunk
        st, body = s.request("POST", "/services/data/indexes", data={"name": INDEX})
        assert st in (201, 409), f"create index {INDEX} -> {st}: {body[:300]}"
        urllib.request.urlopen(urllib.request.Request(MOCK + "/_mock/reset", data=b"", method="POST"),
                               timeout=15).close()
        st, body = s.request("POST", f"{NS}/{REST_ROOT}_account",
                             data={"name": self.account, "api_token": self.token})
        assert st in (200, 201), f"create account -> {st}: {body[:400]}"
        st, body = s.request("POST", f"{NS}/{REST_ROOT}_cloudflare_traffic", data={
            "name": self.input, "account": self.account, "zones": "*", "interval": "30",
            "index": INDEX, "include_device": "1"})
        assert st in (200, 201), f"create input -> {st}: {body[:400]}"
        st, body = s.request("POST", f"{NS}/data/inputs/cloudflare_traffic/{self.input}/enable")
        assert st == 200, f"enable input -> {st}: {body[:300]}"
        st, body = s.request("POST", f"{NS}/{REST_ROOT}_cloudflare_traffic", data=dict(FULL, name=self.full,
                                                                                         account=self.account))
        assert st in (200, 201), f"create full input -> {st}: {body[:400]}"
        st, body = s.request("POST", f"{NS}/data/inputs/cloudflare_traffic/{self.full}/enable")
        assert st == 200, f"enable full input -> {st}: {body[:300]}"

    def teardown(self):
        self.splunk.request("DELETE", f"{NS}/{REST_ROOT}_cloudflare_traffic/{self.full}")
        self.splunk.request("DELETE", f"{NS}/{REST_ROOT}_cloudflare_traffic/{self.input}")
        self.splunk.request("DELETE", f"{NS}/{REST_ROOT}_account/{self.account}")

    def runs(self):
        """Runs the mock has seen: each run lists /zones from page 1."""
        return len([r for r in mock_get("/_mock/requests")
                    if r.get("path") == "/client/v4/zones" and r.get("page") == 1])

    def landed(self):
        """{site: sorted hours} of dimension=total events in Splunk."""
        rows = self.splunk.search(
            f'search index={INDEX} sourcetype="cloudflare:traffic:hourly" dimension=total | stats count by site hour',
            earliest="-10d", latest="now", count=0)
        out = {}
        for r in rows:
            out.setdefault(r["site"], []).append(r["hour"])
        return {k: sorted(v) for k, v in out.items()}

    def wait_landed(self, timeout=420, min_runs=2):
        """Wait until every good zone's served hours are in Splunk and the input has run min_runs times."""
        deadline = time.time() + timeout
        landed, served = {}, {}
        while time.time() < deadline:
            served = {z: mock_served(z) for z in GOOD_ZONES}
            landed = self.landed()
            if all(served[z] for z in GOOD_ZONES) and all(landed.get(z) == served[z] for z in GOOD_ZONES) \
                    and self.runs() >= min_runs:
                break
            time.sleep(10)
        return landed, served

    def full_sourcetypes(self):
        rows = self.splunk.search(f'search index={INDEX} source="cloudflare_traffic://{self.full}" '
                                  "| stats count by sourcetype", earliest="-10d", count=0)
        return {r["sourcetype"]: int(r["count"]) for r in rows}

    def wait_full(self, timeout=300):
        """Wait until every 1.1.0 sourcetype has landed from the full input and it has run twice."""
        deadline = time.time() + timeout
        got = {}
        while time.time() < deadline:
            got = self.full_sourcetypes()
            if set(NEW_SOURCETYPES) <= set(got) and self.runs() >= 4:
                break
            time.sleep(10)
        return got

    def addon_log(self, extra="", count=60):
        rows = self.splunk.search(
            f"search index=_internal source=*ta_cloudflare_traffic_analytics_cloudflare_traffic.log* {extra} "
            "| head %d | table _raw" % count, earliest="-1h", count=count)
        return "\n".join("  " + r.get("_raw", "")[:300] for r in rows) or "  (no add-on log lines)"


@pytest.fixture(scope="session")
def traffic(splunk):
    t = Traffic(splunk)
    t.setup()
    yield t
    t.teardown()


@pytest.fixture(scope="session")
def waited(traffic):
    """Wait once per session for the events to land; tests make their own assertions."""
    landed = traffic.wait_landed()
    traffic.wait_full()
    return landed
