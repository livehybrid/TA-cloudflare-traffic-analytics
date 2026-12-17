"""Install smoke: the built add-on installs into a real Splunk, its input is
registered and introspects, and nothing failed to import at startup."""
from __future__ import annotations

import json

APP = "TA-cloudflare-traffic-analytics"
INPUT = "cloudflare_traffic"


def test_app_installed_and_enabled(splunk):
    entries = splunk.entries(f"/services/apps/local/{APP}")
    assert entries, f"{APP} is not installed"
    content = entries[0]["content"]
    assert content.get("disabled") in (False, 0, "0"), f"{APP} is disabled: {content.get('disabled')}"


def test_modular_input_registered(splunk):
    names = {e["name"] for e in splunk.entries("/services/data/modular-inputs")}
    assert INPUT in names, f"modular input not registered (have: {sorted(names)})"


def test_modinput_scheme_introspects(splunk):
    data = splunk.get_json(f"/services/data/modular-inputs/{INPUT}")
    assert data.get("entry"), f"scheme did not introspect: {json.dumps(data)[:300]}"


def test_no_startup_import_or_init_errors(splunk):
    spl = (
        "search index=_internal log_level=ERROR "
        f'("Unable to initialize modular input \\"{INPUT}\\"" '
        'OR (("ImportError" OR "ModuleNotFoundError" OR "Traceback") '
        f"    AND ({INPUT} OR cloudflare_collector OR cloudflare_account_handler OR import_declare_test))) "
        "earliest=-1h"
    )
    hits = splunk.search(spl, earliest="-1h")
    assert not hits, f"startup import/init errors: {[h.get('_raw', '')[:200] for h in hits[:3]]}"
