"""The ISO-2 lookup names countries the way `geom geo_countries` does, so the
Countries dashboard's choropleth colours them. Checked against the geo_countries
lookup Splunk itself ships, not against a list of our own."""
from __future__ import annotations

import csv
import pathlib

CSV = pathlib.Path(__file__).resolve().parent.parent / "package" / "lookups" / "cloudflare_country_iso2.csv"

# Codes with no shape on the geo_countries map (small territories, Cloudflare's
# XX unknown and T1 Tor). They keep a readable name in tables.
NOT_ON_MAP = set()


def _rows():
    with CSV.open(newline="") as f:
        return list(csv.DictReader(f))


def _feature_ids(splunk):
    rows = splunk.search("| inputlookup geo_countries | fields featureId", count=0)
    return {r["featureId"] for r in rows if r.get("featureId")}


def test_lookup_is_installed(splunk):
    rows = splunk.search("| inputlookup cloudflare_country_iso2 | stats count", count=1)
    assert int(rows[0]["count"]) == len(_rows())


def test_every_mapped_country_is_a_geo_countries_feature(splunk):
    ids = _feature_ids(splunk)
    assert len(ids) > 150, f"geo_countries returned {len(ids)} features"
    missing = sorted((r["code"], r["country"]) for r in _rows()
                     if r["code"] not in NOT_ON_MAP and r["country"] not in ids)
    assert not missing, (f"{len(missing)} lookup names are not geo_countries features: {missing}\n"
                         f"geo_countries featureIds: {sorted(ids)}")


def test_the_lookup_drives_geom(splunk):
    # The dashboard's own route: lookup, then geom. GB must come back with a shape.
    rows = splunk.search('| makeresults | eval value="GB" '
                         "| lookup cloudflare_country_iso2 code AS value OUTPUT country "
                         "| geom geo_countries featureIdField=country | table country geom", count=1)
    assert rows and rows[0].get("country") and rows[0].get("geom"), rows
