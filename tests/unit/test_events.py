"""Event building, windows and slicing (ported from cloudflare_analytics)."""
import json
from datetime import datetime, timedelta, timezone

import cloudflare_collector as cc

UTC = timezone.utc
H = "2026-12-17T10:00:00Z"
GROUP = {
    "dimensions": {"datetime": H}, "uniq": {"uniques": 9},
    "sum": {"requests": 100, "pageViews": 12, "bytes": 5000, "cachedRequests": 30, "cachedBytes": 900,
            "threats": 2, "encryptedRequests": 95,
            "countryMap": [{"clientCountryName": "GB", "requests": 80, "threats": 0, "bytes": 4000},
                           {"clientCountryName": "US", "requests": 20, "threats": 2, "bytes": 1000}],
            "responseStatusMap": [{"edgeResponseStatus": 200, "requests": 90},
                                  {"edgeResponseStatus": 404, "requests": 10}],
            "browserMap": [{"uaBrowserFamily": "Chrome", "pageViews": 12}]},
}
DEVICE_ROWS = [
    {"count": 5, "sum": {"visits": 4, "edgeResponseBytes": 50},
     "dimensions": {"datetimeHour": H, "clientDeviceType": "desktop"}},
    {"count": 3, "sum": {"visits": 2, "edgeResponseBytes": 30},
     "dimensions": {"datetimeHour": H, "clientDeviceType": "desktop"}},
    {"count": 7, "sum": {"visits": 6, "edgeResponseBytes": 70},
     "dimensions": {"datetimeHour": H, "clientDeviceType": "mobile"}},
]


def test_hourly_totals_and_maps():
    evs = cc.hourly_events("a.example", [GROUP])
    by = {(e["dimension"], e["value"]): e for e in evs}
    t = by[("total", "all")]
    assert (t["requests"], t["page_views"], t["unique_visitors"], t["threats"]) == (100, 12, 9, 2)
    assert (t["bytes"], t["cached_requests"], t["cached_bytes"], t["encrypted_requests"]) == (5000, 30, 900, 95)
    assert by[("country", "GB")]["requests"] == 80 and by[("country", "US")]["threats"] == 2
    assert by[("status", "404")]["requests"] == 10
    assert by[("browser", "Chrome")]["page_views"] == 12
    assert len(evs) == 6 and all(e["site"] == "a.example" and e["sampled"] is False for e in evs)
    assert all(e["basis"] == "1h" and e["hour"] == H for e in evs)
    assert len({e["id"] for e in evs}) == 6


def test_device_rows_are_summed_per_hour_and_type():
    evs = cc.device_events("a.example", DEVICE_ROWS)
    assert [(e["value"], e["requests"], e["visits"], e["bytes"]) for e in evs] == [
        ("desktop", 8, 6, 80), ("mobile", 7, 6, 70)]
    assert all(e["sampled"] is True and e["basis"] == "adaptive" for e in evs)


def test_ids_differ_between_sites():
    assert cc.hourly_events("a.example", [GROUP])[0]["id"] != cc.hourly_events("b.example", [GROUP])[0]["id"]


def test_event_json_starts_with_hour_and_is_compact():
    # props.conf: TIME_PREFIX = "hour":" (compact JSON); the first key keeps the lookahead short.
    raw = cc.event_json(cc.hourly_events("a.example", [GROUP])[0])
    assert raw.startswith('{"hour":"%s"' % H)
    assert json.loads(raw)["site"] == "a.example"


def test_parse_zones():
    assert cc.parse_zones("A.example, b.co.uk  c.example,a.example") == ["a.example", "b.co.uk", "c.example"]
    assert cc.parse_zones("") == [] and cc.parse_zones(None) == []
    assert cc.parse_zones(" * ") == ["*"]
    assert cc.parse_zones("a.example, *") == ["*"]


def test_checkpoint_key_has_no_slash():
    key = cc.checkpoint_key("cloudflare_traffic://web", "a.example")
    assert "/" not in key and key == "cloudflare_traffic__web__a.example"
    assert "/" not in cc.checkpoint_key("cloudflare_traffic://a/b", "x")


NOW = datetime(2026, 12, 17, 12, 30, tzinfo=UTC)


def test_first_run_and_next_windows():
    assert cc.hours_to_fetch(None, NOW) == (datetime(2026, 12, 10, 10, tzinfo=UTC),
                                            datetime(2026, 12, 17, 10, tzinfo=UTC))
    assert cc.hours_to_fetch(datetime(2026, 12, 17, 8, tzinfo=UTC), NOW) == (
        datetime(2026, 12, 17, 9, tzinfo=UTC), datetime(2026, 12, 17, 10, tzinfo=UTC))
    assert cc.hours_to_fetch(datetime(2026, 12, 17, 9, tzinfo=UTC), NOW) is None


def test_lag_keeps_the_last_two_hours_back():
    # At 12:30 the hours 10:00 and 11:00 are still open to late data: the window ends at 10:00.
    _, end = cc.hours_to_fetch(datetime(2026, 12, 17, 5, tzinfo=UTC), NOW)
    assert end == NOW.replace(minute=0) - timedelta(hours=2)


def test_a_long_gap_is_capped_at_seven_days():
    start, end = cc.hours_to_fetch(datetime(2026, 11, 1, tzinfo=UTC), NOW)
    assert end - start == timedelta(hours=cc.MAX_HOURS_PER_RUN)


def test_slices_respect_not_older_than_and_max_duration():
    sl = cc.slices(datetime(2026, 12, 10, 10, tzinfo=UTC), datetime(2026, 12, 17, 10, tzinfo=UTC), 86400,
                   3 * 86400, NOW)
    assert sl[0][0] == datetime(2026, 12, 14, 13, tzinfo=UTC) and sl[-1][1] == datetime(2026, 12, 17, 10, tzinfo=UTC)
    assert max(e - s for s, e in sl) <= timedelta(hours=24)
    # Contiguous: each slice starts where the previous one ended.
    assert all(a[1] == b[0] for a, b in zip(sl, sl[1:]))
    assert len(cc.slices(datetime(2026, 12, 17, 4, tzinfo=UTC), datetime(2026, 12, 17, 10, tzinfo=UTC), 3600,
                         31 * 86400, NOW)) == 6
