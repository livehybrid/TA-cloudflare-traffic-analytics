"""An input saved by 1.0.0 (none of the 1.1.0 keys) collects exactly what 1.0.0 collected.

The comparison runs the FROZEN 1.0.0 collector (tests/unit/reference/collector_1_0_0.py,
copied from the released commit) beside the current one, against the same mock
at the same instant, and compares the events written, their sourcetypes and the
checkpoints, byte for byte. It does not look at anything the current code
says about itself.
"""
import importlib.util
import logging
from datetime import datetime, timezone
from pathlib import Path

import pytest

import cloudflare_collector as cc

REF = Path(__file__).resolve().parent / "reference" / "collector_1_0_0.py"
spec = importlib.util.spec_from_file_location("collector_1_0_0", REF)
v100 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v100)

TOKEN = "cftokDEFAULTStestTOKEN0123456789ab"
INPUT = "cloudflare_traffic://top6"
LOG = logging.getLogger("tacf-defaults-test")


class Recorder:
    def __init__(self, to_json):
        self.to_json = to_json
        self.written = []
        self.state = {}

    def get(self, key):
        return self.state.get(key)

    def set(self, key, value):
        self.state[key] = value

    def write(self, events, sourcetype="cloudflare:traffic:hourly"):
        self.written += [(sourcetype, self.to_json(e)) for e in events]


def run_1_0_0(mock, stanza, now):
    r = Recorder(v100.event_json)
    client = v100.CloudflareClient(TOKEN, mock.base)
    include_device = str(stanza.get("include_device", "1")).strip().lower() in ("1", "true", "t", "yes", "y") \
        if str(stanza.get("include_device", "")).strip() else True  # as 1.0.0's helper parsed it
    v100.run_input(client, INPUT, stanza.get("zones"), include_device, r, r.write, v100.Redactor(LOG, TOKEN), now=now)
    return r


def run_current(mock, stanza, now):
    r = Recorder(cc.event_json)
    client = cc.CloudflareClient(TOKEN, mock.base)
    cc.run_input(client, INPUT, stanza.get("zones"), cc.Options.from_stanza(stanza), r, r.write,
                 cc.Redactor(LOG, TOKEN), now=now)
    return r


STANZAS = {
    "live_top6_shape": {"account": "cloudflare", "zones": "alpha.example, bravo.example, charlie.example, "
                        "delta.example, echo.example, broken.example", "include_device": "1",
                        "interval": "3600", "index": "cloudflare_analytics"},
    "star_no_device_key": {"account": "cloudflare", "zones": "*", "interval": "3600", "index": "main"},
    "device_off": {"account": "cloudflare", "zones": "alpha.example, delta.example", "include_device": "0",
                   "interval": "3600", "index": "main"},
}


@pytest.mark.parametrize("name", sorted(STANZAS))
def test_a_1_0_0_stanza_collects_exactly_what_1_0_0_did(mock, name):
    stanza = STANZAS[name]
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    old = run_1_0_0(mock, stanza, now)
    mock.reset()
    new = run_current(mock, stanza, now)
    assert old.written, "positive control: 1.0.0 wrote events"
    assert len(new.written) == len(old.written)
    assert new.written == old.written
    assert new.state == old.state


def test_a_zone_without_the_adaptive_dataset_keeps_its_totals_and_asks_for_no_device_data(mock):
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    new = run_current(mock, {"zones": "echo.example", "include_device": "1"}, now)
    assert new.written and all('"dimension":"device"' not in r[1] for r in new.written)
    assert not [r for r in mock.requests() if r.get("zone") == "echo.example" and r.get("kind") == "device"]


def test_defaults_are_the_1_0_0_behaviour():
    o = cc.Options.from_stanza({"zones": "*", "account": "a"})
    assert (o.include_totals, o.include_exact_dimensions, o.include_device) == (True, True, True)
    assert not any([o.include_request_details, o.include_paths, o.include_path_host, o.include_rum_pageload,
                    o.include_rum_referer_path, o.include_rum_performance, o.include_availability])
    assert (o.granularity, o.lookback_days, o.first_run_hours()) == ("hour", 7, v100.FIRST_RUN_HOURS)


def test_a_1_0_0_stanza_asks_for_no_new_data(mock):
    run_current(mock, STANZAS["star_no_device_key"], datetime.now(timezone.utc))
    paths = {r["path"] for r in mock.requests()}
    assert not [p for p in paths if "/accounts" in p]
    kinds = {r.get("kind") for r in mock.requests() if r["path"] == "/client/v4/graphql"}
    assert kinds <= {"settings", "hourly", "device"}, kinds
