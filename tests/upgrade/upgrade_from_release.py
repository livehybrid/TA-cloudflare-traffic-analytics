"""
Upgrade from the latest GitHub release to this build, on the running Splunk.

Not collected by `pytest tests/` (the file name does not start with test_): CI runs it on its
own, last, because it swaps the add-on under Splunk and restarts it twice.

  1. Install the release tarball over the app directory (local/ and metadata/local.meta kept,
     as an upgrade keeps them) and restart.
  2. With the released code: create an account (API token) and an input through its own REST
     handlers, let it run against the mock Cloudflare until every good zone's hours have landed.
     Then disable the input and record what is indexed.
  3. Install this build the same way and restart, enable the input again and let it run.

The new code must then use everything the release left: the stored token (the mock rejects the
mask or an empty token, so every call it records for the new runs must be authenticated), the
input with its fields and no re-index (every site/hour the release indexed is still there with
the same event count). Every oracle is outside the add-on: the mock's request log, splunkd's conf
endpoints and the index.

If the build IS the latest release (main equals the tag after a release) there is nothing to
upgrade: the module skips with a visible notice instead of failing.

Environment: UPGRADE_FROM (a release tarball) or GITHUB_REPOSITORY and GITHUB_TOKEN (the latest
release's tarball is downloaded); NEW_BUILD (the built app directory: an untouched copy of the
shipped tarball kept apart from stage/, which is the running app).
"""
from __future__ import annotations

import json
import os
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

import pytest

from conftest import APP, CONTAINER, GOOD_ZONES, INDEX, MOCK, NS, REST_ROOT, mock_get, mock_served

APP_DIR = f"/opt/splunk/etc/apps/{APP}"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
NEW_BUILD = os.path.abspath(os.environ.get("NEW_BUILD", os.path.join(ROOT, "build", APP)))
ACCOUNT = "cfupg"
INPUT = "cfupg_all"
TOKEN = "cftokupg" + uuid.uuid4().hex
ZONES = f"{NS}/data/inputs/cloudflare_traffic"
HANDLER = f"{NS}/{REST_ROOT}_cloudflare_traffic"
INPUT_CONF = f"{NS}/configs/conf-inputs/" + urllib.parse.quote("cloudflare_traffic://" + INPUT, safe="")


def _docker(*args, user="root", timeout=600):
    p = subprocess.run(["docker", "exec", "-u", user, CONTAINER, *args], capture_output=True, text=True,
                       timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def _release_tarball(workdir):
    local = os.environ.get("UPGRADE_FROM")
    if local:
        return local
    repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if not repo:
        pytest.fail("set UPGRADE_FROM, or GITHUB_REPOSITORY (and GITHUB_TOKEN) to fetch the latest release")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "ta-upgrade-test"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        release = json.loads(r.read())
    assets = [a for a in release["assets"] if a["name"].startswith(APP + "-") and a["name"].endswith(".tar.gz")]
    assert assets, f"release {release.get('tag_name')} has no {APP} tarball"
    path = os.path.join(workdir, "release.tar.gz")
    req = urllib.request.Request(assets[0]["url"], headers={**headers, "Accept": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=300) as r, open(path, "wb") as f:
        f.write(r.read())
    return path


def _extract(tarball, workdir):
    dest = os.path.join(workdir, "release")
    os.makedirs(dest)
    with tarfile.open(tarball) as t:
        for m in t.getmembers():
            assert not (m.name.startswith("/") or ".." in m.name.split("/")), f"unsafe member {m.name}"
        t.extractall(dest)
    app = os.path.join(dest, APP)
    assert os.path.isfile(os.path.join(app, "default", "app.conf")), f"{tarball} holds no {APP}/default/app.conf"
    return app


def _version(app_dir):
    """[launcher] version from an app directory's default/app.conf."""
    section = None
    for line in open(os.path.join(app_dir, "default", "app.conf")):
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[launcher]" and line.replace(" ", "").startswith("version="):
            return line.split("=", 1)[1].strip()
    raise AssertionError(f"no [launcher] version in {app_dir}")


def _wait_ready(splunk, timeout=600):
    """Three management API answers in a row, then the KV store ready."""
    deadline, good = time.time() + timeout, 0
    while time.time() < deadline and good < 3:
        try:
            st, _ = splunk.request("GET", "/services/server/info", params={"output_mode": "json"})
            good = good + 1 if st == 200 else 0
        except Exception:
            good = 0
        time.sleep(5)
    assert good >= 3, "Splunk did not come back after the restart"
    while time.time() < deadline:
        st, body = splunk.request("GET", "/services/kvstore/status", params={"output_mode": "json"})
        if st == 200 and json.loads(body)["entry"][0]["content"]["current"]["status"] == "ready":
            return
        time.sleep(5)
    raise AssertionError("KV store not ready after the restart")


def install(splunk, app_dir):
    """Replace the add-on with app_dir as an upgrade does (local/ and metadata/local.meta
    kept), restart Splunk and wait for it. Returns the version splunkd reports."""
    rc, out = _docker("sh", "-c", "rm -r -f /tmp/upgrade-src && mkdir -p /tmp/upgrade-src")
    assert rc == 0, out
    p = subprocess.run(["docker", "cp", app_dir, f"{CONTAINER}:/tmp/upgrade-src/{APP}"], capture_output=True,
                       text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    script = f"""
set -e
cd {APP_DIR}
find . -mindepth 1 -maxdepth 1 ! -name local ! -name metadata -exec rm -r {{}} +
find metadata -mindepth 1 ! -name local.meta -exec rm -r {{}} + 2>/dev/null || true
cp -R /tmp/upgrade-src/{APP}/. .
chown -R splunk:splunk .
chmod -R a+rwX .
"""
    rc, out = _docker("sh", "-c", script)
    assert rc == 0, f"installing {app_dir} failed: {out[-2000:]}"
    rc, out = _docker("/opt/splunk/bin/splunk", "restart", "--accept-license", "--answer-yes", "--no-prompt",
                      user="splunk", timeout=900)
    assert rc == 0, f"splunk restart failed: {out[-2000:]}"
    _wait_ready(splunk)
    st, body = splunk.request("GET", f"/services/apps/local/{APP}", params={"output_mode": "json"})
    assert st == 200, f"{APP} not installed after the swap: {st} {body[:300]}"
    return json.loads(body)["entry"][0]["content"].get("version")


def _runs():
    return len([r for r in mock_get("/_mock/requests") if r.get("path") == "/client/v4/zones" and r.get("page") == 1])


def _counts(splunk):
    """{(site, hour): events} of this input's hourly totals in the index."""
    rows = splunk.search(
        f'search index={INDEX} sourcetype="cloudflare:traffic:hourly" source="cloudflare_traffic://{INPUT}" '
        "dimension=total | stats count by site hour", earliest="-10d", count=0)
    return {(r["site"], r["hour"]): int(r["count"]) for r in rows}


def _wait_landed(splunk, min_runs, timeout=420):
    deadline, got = time.time() + timeout, {}
    while time.time() < deadline:
        got = _counts(splunk)
        served = {z: mock_served(z) for z in GOOD_ZONES}
        if _runs() >= min_runs and all(served[z] and all((z, h) in got for h in served[z]) for z in GOOD_ZONES):
            return got
        time.sleep(10)
    return got


def _set_input(splunk, enable):
    verb = "enable" if enable else "disable"
    st, body = splunk.request("POST", f"{ZONES}/{INPUT}/{verb}")
    assert st == 200, f"{verb} {INPUT} -> {st}: {body[:300]}"


@pytest.fixture(scope="module")
def upgrade(splunk):
    assert os.path.isfile(os.path.join(NEW_BUILD, "default", "app.conf")), f"no build at {NEW_BUILD}"
    work = tempfile.mkdtemp(prefix="upgrade_")
    release_dir = _extract(_release_tarball(work), work)
    out = {"release_version": _version(release_dir), "new_version": _version(NEW_BUILD)}
    if out["release_version"] == out["new_version"]:
        pytest.skip(f"NOTICE: the build IS the latest release ({out['new_version']}); there is nothing to upgrade "
                    "from. The upgrade test runs again once main carries a newer build.")

    st, body = splunk.request("POST", "/services/data/indexes", data={"name": INDEX})
    assert st in (200, 201, 409), f"create index -> {st}: {body[:300]}"
    urllib.request.urlopen(urllib.request.Request(MOCK + "/_mock/reset", data=b"", method="POST"), timeout=15).close()
    try:
        # 1-2: the release, configured through its own handlers.
        out["installed_release"] = install(splunk, release_dir)
        st, body = splunk.request("POST", f"{NS}/{REST_ROOT}_account", data={"name": ACCOUNT, "api_token": TOKEN})
        assert st in (200, 201), f"create account with the release -> {st}: {body[:400]}"
        st, body = splunk.request("POST", HANDLER, data={
            "name": INPUT, "account": ACCOUNT, "zones": "*", "interval": "30", "index": INDEX,
            "include_device": "1"})
        assert st in (200, 201), f"create input with the release -> {st}: {body[:400]}"
        _set_input(splunk, True)
        _wait_landed(splunk, 2)
        _set_input(splunk, False)
        time.sleep(35)  # let a run already in flight finish before the swap
        out["release_counts"] = _counts(splunk)
        out["release_runs"] = _runs()
        out["release_conf"] = splunk.get_json(INPUT_CONF)["entry"][0]["content"]

        # 3: this build over it.
        out["installed_new"] = install(splunk, NEW_BUILD)
        _set_input(splunk, True)
        out["new_counts"] = _wait_landed(splunk, out["release_runs"] + 2)
        _set_input(splunk, False)
        out["new_requests"] = [r for r in mock_get("/_mock/requests") if r.get("path") == "/client/v4/zones"][
            out["release_runs"]:]
        out["new_conf"] = splunk.get_json(INPUT_CONF)["entry"][0]["content"]
        out["new_runs"] = _runs()
        yield out
    finally:
        splunk.request("POST", f"{ZONES}/{INPUT}/disable")
        splunk.request("DELETE", f"{HANDLER}/{INPUT}")
        splunk.request("DELETE", f"{NS}/{REST_ROOT}_account/{ACCOUNT}")
        if _version(NEW_BUILD) != (out.get("installed_new") or ""):
            install(splunk, NEW_BUILD)  # never leave the release installed


def _diag(u):
    return (f"\nrelease {u['release_version']} -> build {u['new_version']}"
            f"\nrelease runs {u.get('release_runs')}, runs now {u.get('new_runs')}"
            f"\nrelease events {len(u.get('release_counts', {}))} site/hours, new {len(u.get('new_counts', {}))}")


def test_each_version_was_really_installed(upgrade):
    assert upgrade["installed_release"] == upgrade["release_version"], _diag(upgrade)
    assert upgrade["installed_new"] == upgrade["new_version"], _diag(upgrade)
    assert upgrade["release_version"] != upgrade["new_version"], "release and build have the same version"


def test_the_release_collected_before_the_upgrade(upgrade):
    # Precondition for the rest: the release really ran and indexed every good zone.
    assert upgrade["release_counts"], "the release indexed nothing" + _diag(upgrade)
    assert {z for z, _ in upgrade["release_counts"]} >= set(GOOD_ZONES), _diag(upgrade)


def test_new_code_ran_with_the_token_the_release_stored(upgrade):
    calls = upgrade["new_requests"]
    assert calls, "the upgraded input never listed zones" + _diag(upgrade)
    # The mock refuses the mask (******) and an empty token: an accepted call used the real one.
    assert all(c.get("auth_ok") for c in calls), f"unauthenticated calls after the upgrade: {calls[:3]}" + _diag(upgrade)


def test_upgrade_does_not_reindex_what_the_release_indexed(upgrade):
    before, after = upgrade["release_counts"], upgrade["new_counts"]
    gone = [k for k in before if k not in after]
    assert not gone, f"{len(gone)} site/hours disappeared: {gone[:3]}" + _diag(upgrade)
    changed = {k: (n, after[k]) for k, n in before.items() if after[k] != n}
    assert not changed, f"site/hours whose event count changed (re-indexed): {list(changed.items())[:3]}" + _diag(upgrade)


def test_input_kept_its_name_and_fields(upgrade):
    for key in ("account", "zones", "index", "interval", "include_device"):
        assert str(upgrade["new_conf"].get(key)) == str(upgrade["release_conf"].get(key)), (
            f"{key}: release {upgrade['release_conf'].get(key)!r}, after upgrade {upgrade['new_conf'].get(key)!r}")
    assert upgrade["new_conf"].get("account") == ACCOUNT
    assert TOKEN not in json.dumps(upgrade["new_conf"]), "the token came back in clear"
