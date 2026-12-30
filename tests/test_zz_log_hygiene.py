"""
L10: no Cloudflare API token the add-on is given is in any Splunk log file, in any index
(_internal and _audit included), in clear in a conf file, in the KV store, or in a REST
response.

The add-on keeps one token per account (encrypted by the UCC handler), checks it with
Cloudflare when the account is saved and sends it as a Bearer header on every call. This file
gives it three tokens of Cloudflare's own length (40 characters), sets the Logging tab to
DEBUG so every debug line has its chance, and drives each route a token travels:

  - GOOD: saved (verify call), then one input over every zone with every data set on. One
    zone (broken.example) answers with an error that echoes the Authorization header back,
    so the collector's redaction is on the path the test watches.
  - NOACCT: saved, then an input with Web Analytics on; the mock refuses it every account
    call (its "cftoknoacct" prefix), so the Web Analytics error path runs.
  - REJECTED: the mock answers 401 to verify, so the account handler refuses the save. The
    token only ever passes the handler and its error path.

Then it looks for each token, and for the first half of each (a value cut before it was
redacted would leave only a prefix), everywhere splunkd and the add-on write.

Each "nothing found" has a positive control through the same route: a string that must be
there, and is. Without one, a search or grep that cannot find anything at all would pass.

A token is never written into a search string as it stands: splunkd records every search in
_audit and in the search history, so the test would plant the very thing it looks for. Searches
build each needle from 7-character pieces (_needle), and greps read it from stdin, never from a command line.

File name: it sorts after the other suites, so their inputs have run (and failed, on the
broken zone) by now, and their lines are in the files this one reads.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.parse
import urllib.request
import uuid

import pytest

from conftest import APP, CONTAINER, NS, REST_ROOT, docker_exec, mock_get

_host = urllib.parse.urlparse(os.environ.get("SPLUNK_MGMT_URL", "https://127.0.0.1:8089")).hostname
pytestmark = pytest.mark.skipif(_host not in ("127.0.0.1", "localhost", "::1"),
                                reason="needs the docker harness: the mock and the container's files")

INDEX = "cf_hygiene"
LOG_DIR = "/opt/splunk/var/log"
APP_DIR = f"/opt/splunk/etc/apps/{APP}"
ETC_DIRS = f"{APP_DIR} /opt/splunk/etc/system/local /opt/splunk/etc/users"
ADDON_LOG = f"{LOG_DIR}/splunk/{REST_ROOT}_cloudflare_traffic.log"
LOGGING = f"{NS}/{REST_ROOT}_settings/logging"
VERIFY = "/client/v4/user/tokens/verify"


def _token(prefix):
    """A 40-character token (Cloudflare's length) of letters and digits only: no like() wildcard,
    nothing a URL or a conf file would encode differently."""
    t = prefix + uuid.uuid4().hex + uuid.uuid4().hex
    return t[:40]


TOKENS = {
    "GOOD": _token("cftokHyg"),        # the mock accepts any token starting "cftok"
    "NOACCT": _token("cftoknoacctHyg"),  # ... but no account call for this prefix
    "REJECTED": _token("HygRejected"),   # not "cftok": verify answers 401
}
# The first half of each token as well: a message cut before redaction leaves only a prefix.
NEEDLES = dict(TOKENS, **{k + "_HEAD": v[:20] for k, v in TOKENS.items()})
ACCOUNTS = {"hyg_good": "GOOD", "hyg_noacct": "NOACCT"}
INPUTS = {
    "hyg_all": ("hyg_good", {"zones": "*", "include_device": "1", "include_request_details": "1",
                             "include_paths": "1", "include_rum_pageload": "1", "include_rum_performance": "1",
                             "include_availability": "1", "lookback_days": "1"}),
    "hyg_noacct": ("hyg_noacct", {"zones": "alpha.example", "include_rum_pageload": "1", "lookback_days": "1"}),
}


def _needle(text):
    """An eval expression whose value is `text`, built from 7-character pieces, so neither a
    token nor its 20-character head appears in the search (splunkd keeps the search string in
    _audit and in the user's search history, etc/users/*/search/history)."""
    return ".".join(f'"{text[i:i + 7]}"' for i in range(0, len(text), 7))


def _hits(splunk, base, needles, earliest="-30d"):
    """{label: count} of events whose _raw holds each needle, from one search over `base`."""
    cases = ", ".join(f'like(_raw, "%".{_needle(text)}."%"), "{label}"' for label, text in needles.items())
    rows = splunk.search(f"search {base} | eval hit=case({cases}) | where isnotnull(hit) | stats count by hit",
                         earliest=earliest, count=0)
    return {r["hit"]: int(r["count"]) for r in rows}


def _grep_files(text, paths):
    """Files under `paths` holding `text` (fixed string), found inside the container as root.
    The needle travels on stdin, never on a command line (ps and audit logs show those)."""
    # Only the paths that exist: grep exits 2 for a missing one (etc/users can be absent).
    p = subprocess.run(["docker", "exec", "-i", "-u", "root", CONTAINER, "bash", "-c",
                        (f"set -- $(ls -d {paths} 2>/dev/null); [ $# -gt 0 ] || exit 3; "
                         f"grep -r -F -l -f /dev/stdin \"$@\"; test $? -le 1")],
                       input=text + "\n", capture_output=True, text=True, timeout=240)
    if p.returncode != 0:  # grep's 1 ("no match") is turned into 0 above; 2 is a real failure
        pytest.fail(f"grep under {paths} failed ({p.returncode}): {p.stderr[-300:]}")
    return [line for line in p.stdout.splitlines() if line.strip()]


def _addon_lines(fragment):
    _rc, out, _ = docker_exec("bash", "-c", f"cat {ADDON_LOG}* 2>/dev/null")
    return [ln for ln in out.splitlines() if fragment in ln]


def _verify_calls(ok):
    return len([r for r in mock_get("/_mock/requests") if r.get("path") == VERIFY and r.get("auth_ok") is ok])


class Run:
    responses: dict  # label -> body of a REST response that could carry a token
    refused: tuple  # (status, body) of the refused save


@pytest.fixture(scope="module")
def run(splunk):
    rc, _, err = docker_exec("true")
    if rc != 0:
        pytest.skip(f"container {CONTAINER!r} not reachable: {err[-200:]}")
    r = Run()
    r.responses = {}
    st, body = splunk.request("POST", "/services/data/indexes", data={"name": INDEX})
    assert st in (201, 409), f"create index -> {st}: {body[:300]}"
    st, body = splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "DEBUG"})
    assert st == 200, f"Logging tab -> {st}: {body[:300]}"
    try:
        for name, label in ACCOUNTS.items():
            st, body = splunk.request("POST", f"{NS}/{REST_ROOT}_account", params={"output_mode": "json"},
                                      data={"name": name, "api_token": TOKENS[label]})
            assert st in (200, 201), f"create account {name} -> {st}: {body[:300]}"
            r.responses[f"POST account {name}"] = body
        before = _verify_calls(False)
        r.refused = splunk.request("POST", f"{NS}/{REST_ROOT}_account", params={"output_mode": "json"},
                                   data={"name": "hyg_rejected", "api_token": TOKENS["REJECTED"]})
        r.responses["POST account hyg_rejected (refused)"] = r.refused[1]
        r.rejected_verify_calls = _verify_calls(False) - before
        for name, (account, extra) in INPUTS.items():
            st, body = splunk.request("POST", f"{NS}/{REST_ROOT}_cloudflare_traffic", params={"output_mode": "json"},
                                      data=dict(extra, name=name, account=account, interval="30", index=INDEX))
            assert st in (200, 201), f"create input {name} -> {st}: {body[:300]}"
            r.responses[f"POST input {name}"] = body
            st, body = splunk.request("POST", f"{NS}/data/inputs/cloudflare_traffic/{name}/enable")
            assert st == 200, f"enable {name} -> {st}: {body[:300]}"

        deadline = time.time() + 360
        while time.time() < deadline:
            if (_addon_lines("input=cloudflare_traffic://hyg_all finished") and _addon_lines("input=cloudflare_traffic://hyg_noacct finished")
                    and [ln for ln in _addon_lines("input=cloudflare_traffic://hyg_all zone=broken.example") if "failed" in ln]):
                break
            time.sleep(10)
        time.sleep(30)  # late lines, and _internal indexing the log files

        # Every REST read that serves an account, an input or the settings, as the UI and an
        # admin would make them. storage/passwords is left out on purpose: it hands the clear
        # token to an admin by design (and is the positive control that the token is stored).
        for label, path in {
            "GET account list": f"{NS}/{REST_ROOT}_account",
            "GET account hyg_good": f"{NS}/{REST_ROOT}_account/hyg_good",
            "GET account hyg_noacct": f"{NS}/{REST_ROOT}_account/hyg_noacct",
            "GET conf-account": f"{NS}/configs/conf-{REST_ROOT}_account",
            "GET input list (UCC)": f"{NS}/{REST_ROOT}_cloudflare_traffic",
            "GET data/inputs": f"{NS}/data/inputs/cloudflare_traffic",
            "GET conf-inputs": f"{NS}/configs/conf-inputs",
            "GET settings": f"{NS}/{REST_ROOT}_settings/logging",
        }.items():
            st, body = splunk.request("GET", path, params={"output_mode": "json", "count": "0"})
            assert st == 200, f"{label} -> {st}: {body[:300]}"
            r.responses[label] = body
        yield r
    finally:
        for name in INPUTS:
            splunk.request("POST", f"{NS}/data/inputs/cloudflare_traffic/{name}/disable")
            splunk.request("DELETE", f"{NS}/{REST_ROOT}_cloudflare_traffic/{name}")
        for name in list(ACCOUNTS) + ["hyg_rejected"]:
            splunk.request("DELETE", f"{NS}/{REST_ROOT}_account/{name}")
        splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "INFO"})


def _labels():
    return sorted(NEEDLES)


def test_tokens_are_long_and_distinct():
    assert len(set(NEEDLES.values())) == len(NEEDLES)
    assert all(len(v) == 40 for v in TOKENS.values())
    assert all(v.isalnum() for v in NEEDLES.values()), "a like() wildcard or an encodable character"


def test_every_route_ran_with_its_token(run, splunk):
    # Precondition for every "nothing found" below: each token was really used.
    st, body = run.refused
    assert st >= 400 and "Invalid API Token" in body, f"the rejected token was not refused: {st} {body[:300]}"
    assert run.rejected_verify_calls >= 1, "the handler never sent the rejected token to Cloudflare"
    assert _addon_lines("input=cloudflare_traffic://hyg_all finished"), "the GOOD input never finished a run"
    assert _addon_lines("input=cloudflare_traffic://hyg_noacct finished"), "the NOACCT input never finished a run"
    assert splunk.search(f"search index={INDEX} | head 1", earliest="-30d", count=1), "nothing indexed"
    st, body = splunk.request("GET", f"{NS}/storage/passwords", params={"output_mode": "json", "count": "0"})
    stored = [e["content"].get("clear_password", "") for e in json.loads(body)["entry"]]
    for label in ACCOUNTS.values():
        assert any(TOKENS[label] in p for p in stored), f"{label} is not in storage/passwords"
    assert not any(TOKENS["REJECTED"] in p for p in stored), "the refused token was stored"


def test_the_echoed_token_was_redacted(run):
    # Positive control for the redaction itself: the broken zone's error carries the
    # Authorization header back, and the log line shows the mask where the token was.
    lines = [ln for ln in _addon_lines("input=cloudflare_traffic://hyg_all zone=broken.example") if "authorised by" in ln]
    assert lines, "the broken zone's echoed error never reached the add-on log"
    assert all("<redacted>" in ln for ln in lines), [ln.split("authorised by", 1)[1][:40] for ln in lines[:2]]


def test_log_files_hold_this_runs_lines(run):
    assert _grep_files("input=cloudflare_traffic://hyg_all", LOG_DIR), f"no line of this run under {LOG_DIR}"


@pytest.mark.parametrize("label", _labels())
def test_token_is_in_no_log_file(run, label):
    assert _grep_files("input=cloudflare_traffic://hyg_all", LOG_DIR), "positive control"
    found = _grep_files(NEEDLES[label], LOG_DIR)
    assert not found, f"{label} is in {found}"


@pytest.mark.parametrize("label", _labels())
def test_token_is_in_no_index(run, splunk, label):
    hits = _hits(splunk, "index=* OR index=_*",
                 {label: NEEDLES[label], "CONTROL_LOG": "input=cloudflare_traffic://hyg_all", "CONTROL_EVENT": "alpha.example"})
    assert hits.pop("CONTROL_LOG", 0) > 0, "positive control: _internal holds no line of this run"
    assert hits.pop("CONTROL_EVENT", 0) > 0, "positive control: no event names a mock zone"
    assert not hits, f"in an index: {hits}"


@pytest.mark.parametrize("label", _labels())
def test_token_is_in_clear_in_no_conf_file(run, label):
    # Read while the accounts and inputs are still on disk (the fixture's teardown removes them).
    assert _grep_files("hyg_good", f"{APP_DIR}/local"), "positive control: the account stanza"
    assert _grep_files("hyg_all", f"{APP_DIR}/local"), "positive control: the input stanza"
    found = _grep_files(NEEDLES[label], ETC_DIRS)
    assert not found, f"{label} in clear in {found}"


@pytest.mark.parametrize("label", _labels())
def test_token_is_in_no_rest_response(run, label):
    good = run.responses["GET account hyg_good"]
    assert "hyg_good" in good and "api_token" in good, "positive control: the account read serves the token field"
    found = [k for k, body in run.responses.items() if NEEDLES[label] in body]
    assert not found, f"{label} is in the response to {found}"


def test_token_is_not_in_the_kv_store(run, splunk):
    cols = [e["name"] for e in splunk.entries(f"{NS}/storage/collections/config")
            if e.get("acl", {}).get("app") == APP]
    assert cols, "positive control: the add-on has no KV collection"
    blob = ""
    for c in cols:
        st, body = splunk.request("GET", f"{NS}/storage/collections/data/{c}", params={"output_mode": "json"})
        assert st == 200, f"read {c} -> {st}"
        blob += body
    assert "hyg_all" in blob, "positive control: no checkpoint of this run's input"
    found = [label for label, text in NEEDLES.items() if text in blob]
    assert not found, f"in the KV store: {found}"
