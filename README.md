# Cloudflare Traffic Analytics Add-on for Splunk

`TA-cloudflare-traffic-analytics` brings Cloudflare's hourly traffic analytics for your zones into
Splunk through the Cloudflare GraphQL Analytics API, with seven Dashboard Studio dashboards. It
works on the Free and Pro plans and needs one read-only API token.

## What it collects

One input, `cloudflare_traffic`, writes events with the sourcetype `cloudflare:traffic:hourly`:
one JSON event per zone, hour and dimension value, timestamped with the hour (UTC).

| dimension | Cloudflare dataset | Exact or sampled | Fields |
|---|---|---|---|
| total | httpRequests1hGroups | exact | requests, page_views, unique_visitors, bytes, cached_requests, cached_bytes, threats, encrypted_requests |
| country | httpRequests1hGroups countryMap | exact | requests, threats, bytes (`value` is the ISO 3166 alpha-2 code) |
| status | httpRequests1hGroups responseStatusMap | exact | requests (`value` is the HTTP status) |
| browser | httpRequests1hGroups browserMap | exact | page_views |
| device | httpRequestsAdaptiveGroups | sampled | requests, visits, bytes |

Every event also has `hour`, `site` (the zone name), `basis` (`1h` or `adaptive`), `sampled`,
`dimension`, `value` and `id`. There is no JSON field called `source`.

Each closed hour is written once per zone, two hours after it ends (Cloudflare can still add late
data in the first hour). The first run goes back seven days, or as far as the zone's plan allows
(hourly totals: about three days on Free). Each run reads the zone's own query limits and splits
its queries to fit them. A zone that fails is logged and retried next run without holding up the
others. Progress is kept per input and zone in the KV store.

Unique visitors are counted per hour by Cloudflare: do not add them up across hours.

### What it deliberately does not collect

**Aggregate counts only.** The add-on never asks Cloudflare for request paths, host names, query
strings, referrers, IP addresses, user agents or ASNs, so none of them can reach Splunk (they can
carry personal data, codes and tokens). A unit test checks every query for those fields. The API
token is stored encrypted and is never written to a log.

## Set-up

1. **Create a Cloudflare API token** (My Profile > API Tokens > Create Token > Custom token) with
   one permission, **Zone > Analytics > Read**, and under Zone Resources only the zones you want.
2. **Add the account:** in the add-on, Configuration > Account > Add. Give it a name and paste the
   token. The add-on checks the token with Cloudflare (`/user/tokens/verify`) before saving it.
3. **Create an index** for the events, for example `cloudflare`.
4. **Add an input:** Inputs > Create New Input. Choose the account, list the zones (zone names
   separated by commas, or `*` for every zone the token can see), the index and the interval
   (default 3600 seconds). *Device types (sampled)* is on by default.
5. **Point the dashboards at your index:** the macro `cloudflare_traffic_index` is
   `index=cloudflare`. If your index has another name, change the macro (Settings > Advanced
   search > Search macros), or set it in `local/macros.conf`.

Install the add-on on the search head (dashboards, macros, lookup) and wherever the input runs
(a heavy forwarder or the search head). Props are search time, apart from the timestamp, so the
indexers need it too in a distributed deployment.

Logging: Configuration > Logging sets the level of the add-on's log
(`ta_cloudflare_traffic_analytics_cloudflare_traffic.log`, in `index=_internal`).

## Dashboards

Each has a site dropdown (All, or one zone) and a time picker.

| Dashboard | Shows |
|---|---|
| Overview | Requests, page views, threats and cache ratio, with daily trends |
| Traffic over time | Requests, page views and unique visitors an hour |
| Countries | A world choropleth of requests, top countries and the top five over time |
| Status and errors | Responses by status class, the 4xx and 5xx rates and the status codes |
| Threats | Threats over time and by country |
| Browsers and devices | Page views by browser, and requests by device type (sampled) |
| Cache | Requests and bytes served from cache, over time and by site |

The Countries and Threats maps use the lookup `cloudflare_country_iso2`, which maps Cloudflare's
ISO 3166 alpha-2 codes to the names `geom geo_countries` uses.

## Volume

About 60 to 170 events per zone per hour, depending on how many countries, status codes and
browsers a zone sees: roughly 0.3 to 0.9 MB a day per zone.

## How it compares

| App | What it does | Plans |
|---|---|---|
| Splunkbase 6747 | Ingests Cloudflare zone and WAF configuration, plus audit and WAF events | |
| Splunkbase 4501 | Logpush, per-request logs | Paid plans |
| This add-on | Traffic analytics through GraphQL, aggregate counts only, one read-only token | Free and Pro |

## Development

- `package/`, `globalConfig.json`: the UCC add-on. Build with `ucc-gen build --source package`.
- `package/bin/cloudflare_collector.py`: the queries and collection logic (no Splunk imports).
- `tools/gen_dashboards.py`: writes the dashboards in `package/default/data/ui/views/`.
- `tests/unit/`: pytest, no Splunk, against the mock in `docker/mock/` run in-process.
- `tests/`: integration tests on a real Splunk in Docker (`docker/`), against the mock Cloudflare;
  `e2e/`: Playwright tests of the Configuration page and the dashboards; `tests/live/`: the weekly
  real-API canary.
- CI: `.github/workflows/build-test.yaml`, using `livehybrid/deploy-splunk-app-action`.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
