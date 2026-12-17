"""run_input against the mock Cloudflare (docker/mock/mock_cloudflare.py, in-process).

What the add-on wrote is compared with what the mock says it served
(/_mock/served, /_mock/requests), a record the collector never reads.
"""
import logging
from datetime import datetime, timedelta, timezone

import pytest

import cloudflare_collector as cc

TOKEN = "cftokUNITtestTOKEN0123456789abcdef"
INPUT = "cloudflare_traffic://unit"
GOOD = ["alpha.example", "bravo.example", "charlie.example", "delta.example", "echo.example"]
BROKEN = "broken.example"


class Journal:
    """Checkpoints and writes, in one ordered log."""

    def __init__(self):
        self.log = []
        self.state = {}
        self.events = []
        self.sourcetypes = []

    def get(self, key):
        return self.state.get(key)

    def set(self, key, value):
        self.log.append(("checkpoint", key, value))
        self.state[key] = value

    def write(self, events, sourcetype=cc.SOURCETYPE):
        for e in events:
            self.log.append(("event", e["site"], e.get("hour") or e.get("period_start")))
            self.sourcetypes.append(sourcetype)
        self.events.extend(events)


@pytest.fixture
def logger():
    lg = logging.getLogger("tacf-unit-test")
    lg.setLevel(logging.DEBUG)
    return lg


@pytest.fixture
def captured(logger):
    """Every record the logger emits, read from a handler on the logger itself."""
    records = []

    class Grab(logging.Handler):
        def emit(self, record):
            records.append(self.format(record))

    h = Grab(level=logging.DEBUG)
    logger.addHandler(h)
    yield records
    logger.removeHandler(h)


def run(mock, zones="*", include_device=True, journal=None, logger=None):
    journal = journal or Journal()
    client = cc.CloudflareClient(TOKEN, mock.base)
    log = cc.Redactor(logger or logging.getLogger("tacf-unit-test"), TOKEN)
    result = cc.run_input(client, INPUT, zones, include_device, journal, journal.write, log)
    return journal, result


def hours_written(journal, site, dimension="total"):
    return sorted(e["hour"] for e in journal.events if e["site"] == site and e["dimension"] == dimension)


def hours_served(mock, site, dataset="hourly"):
    return sorted({r["hour"] for r in mock.served(site, dataset)})


# ---- /zones paging and "*" ----
def test_zones_follows_every_page(mock):
    tags = cc.CloudflareClient(TOKEN, mock.base).zones()
    assert tags == mock.get("/_mock/zones")
    pages = sorted(r["page"] for r in mock.requests() if r["path"] == "/client/v4/zones")
    assert pages == [1, 2, 3]  # five zones, two a page


def test_star_collects_every_visible_zone(mock):
    journal, (done, failed) = run(mock, "*")
    assert {e["site"] for e in journal.events} == set(GOOD)
    assert (done, failed) == (5, 1)


def test_named_zones_only(mock):
    journal, _ = run(mock, "Bravo.example, delta.example")
    assert {e["site"] for e in journal.events} == {"bravo.example", "delta.example"}
    assert {r.get("zone") for r in mock.requests() if r["path"] == "/client/v4/graphql"} == {
        "bravo.example", "delta.example"}


# ---- What was written is exactly what the mock served ----
def test_events_cover_exactly_the_hours_served(mock):
    journal, _ = run(mock, "*")
    for site in GOOD:
        served = hours_served(mock, site)
        assert served, site
        assert hours_written(journal, site) == served, site
        assert sorted({e["hour"] for e in journal.events if e["site"] == site and e["dimension"] == "device"}) == \
            hours_served(mock, site, "device"), site


def test_windows_are_sliced_to_each_zones_limits(mock):
    run(mock, "charlie.example")
    windows = [(r["s"], r["e"]) for r in mock.requests() if r.get("kind") == "hourly"]
    assert len(windows) > 1
    for s, e in windows:
        assert cc.parse_iso(e) - cc.parse_iso(s) <= timedelta(hours=6)
    # Contiguous, no hour asked twice.
    assert all(a[1] == b[0] for a, b in zip(windows, windows[1:]))


def test_second_run_writes_nothing_new(mock):
    journal, _ = run(mock, "alpha.example")
    first = len(journal.events)
    mock.reset()
    run(mock, "alpha.example", journal=journal)
    assert len(journal.events) == first
    assert mock.served("alpha.example") == []


def test_resume_from_checkpoint(mock):
    end = (datetime.now(timezone.utc) - timedelta(hours=cc.LAG_HOURS)).replace(minute=0, second=0, microsecond=0)
    last = end - timedelta(hours=3)
    journal = Journal()
    journal.state[cc.checkpoint_key(INPUT, "delta.example")] = cc.iso(last)
    run(mock, "delta.example", journal=journal)
    want = [cc.iso(last + timedelta(hours=1)), cc.iso(last + timedelta(hours=2))]
    assert hours_served(mock, "delta.example") == want
    assert hours_written(journal, "delta.example") == want
    assert journal.state[cc.checkpoint_key(INPUT, "delta.example")] == want[-1]


def test_include_device_off_asks_for_no_device_data(mock):
    journal, _ = run(mock, "alpha.example", include_device=False)
    assert not [r for r in mock.requests() if r.get("kind") == "device"]
    assert not [e for e in journal.events if e["dimension"] == "device"]
    assert hours_written(journal, "alpha.example")  # positive control


# ---- One failing zone does not stop the others, and its checkpoint does not move ----
def test_failing_zone_is_isolated_and_not_checkpointed(mock):
    journal = Journal()
    broken_key = cc.checkpoint_key(INPUT, BROKEN)
    journal.state[broken_key] = None
    run(mock, "alpha.example, broken.example, missing.example, delta.example", journal=journal)
    assert {e["site"] for e in journal.events} == {"alpha.example", "delta.example"}
    saved = {k for kind, k, _ in [x for x in journal.log if x[0] == "checkpoint"]}
    assert saved == {cc.checkpoint_key(INPUT, "alpha.example"), cc.checkpoint_key(INPUT, "delta.example")}
    assert journal.state[broken_key] is None
    # Positive control: the broken zone was really asked (it failed at Cloudflare, not before).
    assert [r for r in mock.requests() if r.get("zone") == BROKEN and r.get("kind") == "hourly"]


def test_failing_zone_keeps_its_old_checkpoint(mock):
    journal = Journal()
    old = cc.iso((datetime.now(timezone.utc) - timedelta(hours=10)).replace(minute=0, second=0, microsecond=0))
    journal.state[cc.checkpoint_key(INPUT, BROKEN)] = old
    run(mock, "*", journal=journal)
    assert journal.state[cc.checkpoint_key(INPUT, BROKEN)] == old


def test_checkpoint_is_the_last_hour_served(mock):
    journal, _ = run(mock, "*")
    for site in GOOD:
        assert journal.state[cc.checkpoint_key(INPUT, site)] == hours_served(mock, site)[-1], site


# ---- The checkpoint is saved only after the zone's events are written ----
def test_checkpoint_written_after_the_events(mock):
    journal, _ = run(mock, "alpha.example, delta.example")
    for site in ("alpha.example", "delta.example"):
        key = cc.checkpoint_key(INPUT, site)
        ck = [i for i, x in enumerate(journal.log) if x[0] == "checkpoint" and x[1] == key]
        ev = [i for i, x in enumerate(journal.log) if x[0] == "event" and x[1] == site]
        assert ck and ev, site
        assert len(ck) == 1 and ck[0] > max(ev), "%s: checkpoint at %s, last event at %s" % (site, ck, max(ev))


def test_a_failed_write_does_not_move_the_checkpoint(mock):
    journal = Journal()

    def failing_write(events):
        raise IOError("stdout closed")

    client = cc.CloudflareClient(TOKEN, mock.base)
    done, failed = cc.run_input(client, INPUT, "alpha.example", True, journal, failing_write,
                                cc.Redactor(logging.getLogger("tacf-unit-test"), TOKEN))
    assert (done, failed) == (0, 1)
    assert cc.checkpoint_key(INPUT, "alpha.example") not in journal.state


# ---- The token never reaches the log ----
def test_token_never_logged(mock, logger, captured):
    run(mock, "*", logger=logger)
    text = "\n".join(captured)
    # Positive controls: the token was sent and accepted, and the broken zone's
    # error (which echoes the Authorization header) reached the log, redacted.
    assert all(r["auth_ok"] for r in mock.requests())
    assert "broken.example" in text and "authorised by" in text
    assert TOKEN not in text
    assert cc.Redactor.MASK in text


def test_token_not_in_logged_errors_from_any_zone(mock, logger, captured):
    run(mock, "broken.example", logger=logger)
    assert captured and all(TOKEN not in line for line in captured)
