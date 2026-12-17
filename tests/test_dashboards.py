"""Every dashboard search runs without errors on a real Splunk, over the mock's
events, with the dropdown on All and the picker on the last 7 days. The
searches are read from the dashboard files in the repo, as Splunk loads them."""
from __future__ import annotations

import json
import pathlib
import re

import pytest

from conftest import APP

VIEWS = pathlib.Path(__file__).resolve().parent.parent / "package" / "default" / "data" / "ui" / "views"
DASHBOARDS = sorted(VIEWS.glob("cloudflare_*.xml"))


def _definition(path):
    return json.loads(re.search(r"<!\[CDATA\[(.*)\]\]>", path.read_text(), re.S).group(1))


def test_twelve_dashboards():
    assert len(DASHBOARDS) == 12, [p.name for p in DASHBOARDS]


def test_dashboards_are_installed(splunk):
    names = {e["name"] for e in splunk.entries(f"/servicesNS/nobody/{APP}/data/ui/views")}
    assert {p.stem for p in DASHBOARDS} <= names


@pytest.mark.parametrize("path", DASHBOARDS, ids=lambda p: p.stem)
def test_dashboard_searches_run_cleanly(splunk, waited, path):
    d = _definition(path)
    assert {"input_site", "input_tr"} <= set(d["inputs"]), "every dashboard has a site dropdown and a time picker"
    with_rows = 0
    for name, ds in d["dataSources"].items():
        q = ds["options"]["query"]
        assert re.match(r"`cloudflare_(traffic_events|traffic_details|traffic_paths|rum_pageload|rum_performance|"
                        r"availability)`", q), f"{name} does not start with a data set macro"
        q = q.replace("$site$", "*")
        st, body = splunk.request("POST", f"/servicesNS/nobody/{APP}/search/jobs/oneshot", data={
            "search": q if q.lstrip().startswith("|") else "search " + q, "output_mode": "json",
            "earliest_time": "-7d@h", "latest_time": "now", "count": 5})
        assert st == 200, f"{name}: HTTP {st}: {body[:400]}"
        out = json.loads(body) if body.strip() else {}
        bad = [m for m in out.get("messages", []) if m.get("type") in ("ERROR", "FATAL")]
        assert not bad, f"{name}: {bad}"
        with_rows += bool(out.get("results"))
    # Positive control: the searches really reach the events (a broken macro returns nothing, cleanly).
    assert with_rows >= len(d["dataSources"]) - 1, f"{path.stem}: only {with_rows} searches returned rows"
