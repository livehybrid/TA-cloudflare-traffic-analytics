# Cloudflare Traffic Analytics Add-on for Splunk

`TA-cloudflare-traffic-analytics` brings Cloudflare's hourly traffic analytics for your zones into
Splunk through the Cloudflare GraphQL Analytics API, with twelve Dashboard Studio dashboards. It
works on the Free and Pro plans and needs one read-only API token.

Get it from Splunkbase: [app 10968](https://splunkbase.splunk.com/app/10968).

Each data set is a tick-box on the input. Out of the box an input collects what 1.0.0 did (zone
totals, the exact dimensions and the sampled device breakdown); everything added in 1.1.0 is off
until you tick it.

## Data sets

| Data set (tick-box) | Default | Plan and permission | Sourcetype | Fields stored | Privacy |
|---|---|---|---|---|---|
| Zone hourly totals | on | Free and up; Zone Analytics Read | `cloudflare:traffic:hourly` | requests, page views, unique visitors, bytes, cached requests and bytes, threats, encrypted requests | aggregate counts |
| Exact dimensions | on | Free and up; Zone Analytics Read | `cloudflare:traffic:hourly` | country (ISO-2), status code, browser family | aggregate counts |
| Sampled device breakdown | on | Free and up; Zone Analytics Read | `cloudflare:traffic:hourly` | device type: requests, visits, bytes | sampled; aggregate |
| Request details | off | the adaptive dataset (Free and up); Zone Analytics Read | `cloudflare:traffic:dimensions` | content type, cache status, HTTP version, TLS version, status class: requests, visits, bytes | sampled; no paths or hosts |
| Per-path requests | off | the adaptive dataset; Zone Analytics Read | `cloudflare:traffic:paths` | sanitised path (and `hostname` if ticked): requests, visits, bytes, 1xx to 5xx counts; top N per period plus `(other)` | **stores paths**, sanitised (below) |
| Web Analytics page views | off | Web Analytics on the zone; **Account Analytics Read** | `cloudflare:rum:pageload` | page views and visits per page host (`hostname`, so a dev subdomain can be filtered out) by sanitised path, referrer host (and sanitised referrer path if ticked), country, browser family, OS, device type | **stores paths and referrer hosts**, sanitised |
| Web Analytics performance and Core Web Vitals | off | Web Analytics on the zone; **Account Analytics Read** | `cloudflare:rum:performance` | page load timings (DNS, connect, request, response, page load, first paint, first contentful paint), LCP, INP and CLS percentiles with good, needs improvement and poor counts, overall and per sanitised path | **stores paths**, sanitised |
| Availability events | off | any | `cloudflare:availability` | per zone, data set and run: available, reason, max_duration, not_older_than | none |

The 1.0.0 sourcetype is unchanged. The new sourcetypes all carry `site`, `period_start`,
`granularity`, `dataset`, `sampled` and `id`, and are timestamped with `period_start` (UTC).

Other input options: **granularity** (hour, 15 minutes or day) for the request details, path and
Web Analytics sets (totals and the device breakdown stay hourly); **first-run lookback** in days,
limited by what each zone's plan keeps; **top paths per period** (default 100); **path include and
exclude regexes**; and optionally the **Web Analytics account tags and site tags**.

**Web Analytics across accounts.** Zones can sit in several Cloudflare accounts, and so can their
Web Analytics sites. The add-on asks every account in the union of the *Web Analytics account tags*
(a list of account ids, separated by commas or spaces; optional), the account of each chosen zone
(from `GET /zones`) and any account `GET /accounts` lists (a zone-scoped token often lists none). In
each account it reads the site list (`/accounts/{id}/rum/site_info/list`); if that is refused (it
needs Account Settings Read) it finds the sites from the last 7 days of page loads instead, grouped by
site tag and host. A site belongs to a zone by its zone tag, else by host (the zone or a subdomain
such as `www.` or `blog.`; the longest zone name wins). One site often covers several hosts (for
example `my.`, `my-dev.` and the apex): it is collected once, for its zone, and each page-view event
carries the page's host in `hostname`. Every Web Analytics query is sent to the account that holds the site.
An account the token cannot read is logged, reported in the availability events of its own zones,
and the other accounts carry on. A zone with no site says "no Web Analytics site found for this
zone (or no page loads in 7 days)". In *site tags*, a `zone=tag` pair uses that zone's account and
a bare tag needs exactly one account tag (otherwise it is skipped, with a warning in the log).

**Plan aware.** Each run reads every requested dataset's settings for the zone (and the account for
Web Analytics) and skips what the plan does not provide, with one INFO line per zone and dataset.
The input page refuses to save a request details or paths set that no chosen zone's plan can
provide, for example "Per-path requests: not available for example.com (not enabled on this plan)",
and a Web Analytics account tag that is not a 32-character hexadecimal account id. It never refuses
a Web Analytics set: discovery, permissions and recent page loads do not make an input invalid, so
those problems are logged as warnings by the input check (for example "Web Analytics page views: not
available for example.com (no Web Analytics site found for this zone (or no page loads in 7
days))") and reported again by each run in the log and the availability events. If Cloudflare cannot
be reached at save time it lets the input save and logs a warning. If the token lacks Account
Analytics Read, the Web Analytics sets say so in the log and in the availability events, and the
zone sets carry on.

### Path sanitising

Every request path and referrer path is sanitised before it is stored:
- the query string, fragment and `;parameters` are dropped, and repeated slashes are collapsed;
- a segment becomes `:id` if it is a UUID, 8 or more hex characters, contains 6 or more digits in a
  row, is an email address, mixes letters and digits over 8 or more characters (claim codes,
  base64url and hex tokens), or is 20 or more characters of mixed case;
- every segment after a segment named reset, invite, claim, token, verify, confirm, auth, magic,
  unsubscribe, f or c becomes `:id`.

This is strict on purpose: a slug such as `greenhouse-8x6` is masked too, because it cannot be
told apart from a claim code. Your include and exclude regexes run on the sanitised path, so they
can only narrow what is kept. Referrers keep the host as Cloudflare gives it.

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

The add-on never asks Cloudflare for client IP addresses, raw user agent strings, ASNs, query
strings, fragments or cookies, in any data set. With the default tick-boxes it stores aggregate
counts only: no paths, host names or referrers. Unit tests check every query the add-on can send
for those fields. The API token is stored encrypted and is never written to a log.

## Set-up

1. **Create a Cloudflare API token** (My Profile > API Tokens > Create Token > Custom token) with
   **Zone > Analytics > Read**, and under Zone Resources only the zones you want. For the Web
   Analytics data sets add **Account > Account Analytics > Read** for the account.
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
| Availability | What each zone's plan provides, from the availability events |
| Request details | Content type, cache status, HTTP and TLS versions, status class |
| Pages | Top paths, path trends and status by path (empty until per-path requests is ticked) |
| Web Analytics | Page views and visits, top pages, referrers, countries, browsers, OS and devices |
| Performance and Core Web Vitals | LCP, INP and CLS percentiles and good, needs improvement and poor shares by page, plus the page load breakdown |

Each data set also has its own macro over `cloudflare_traffic_index`: `cloudflare_traffic_events`,
`cloudflare_traffic_details`, `cloudflare_traffic_paths`, `cloudflare_rum_pageload`,
`cloudflare_rum_performance` and `cloudflare_availability`.

The Countries and Threats maps use the lookup `cloudflare_country_iso2`, which maps Cloudflare's
ISO 3166 alpha-2 codes to the names `geom geo_countries` uses.

## Volume

With the default data sets: about 60 to 170 events per zone per hour, depending on how many
countries, status codes and browsers a zone sees, roughly 0.3 to 0.9 MB a day per zone. Request
details add about 20 to 40 events per zone per period; per-path requests add up to the top N plus
one per period (and per hostname if ticked); Web Analytics adds up to about 2N plus 30 per site per
period. A 15-minute granularity multiplies the new sets by four.

## How it compares

| App | What it does | Plans |
|---|---|---|
| Splunkbase 6747 | Ingests Cloudflare zone and WAF configuration, plus audit and WAF events | |
| Splunkbase 4501 | Logpush, per-request logs | Paid plans |
| This add-on | Traffic analytics through GraphQL, aggregate counts only, one read-only token | Free and Pro |

## Development

- `package/`, `globalConfig.json`: the UCC add-on. Build with `ucc-gen build --source package`.
- `package/bin/cloudflare_collector.py`: the 1.0.0 queries, the input options and the run (no Splunk imports);
  `cloudflare_datasets.py`: the 1.1.0 data sets; `cloudflare_sanitise.py`: path sanitising and top N.
- `tools/gen_dashboards.py`: writes the dashboards in `package/default/data/ui/views/`.
- `tests/unit/`: pytest, no Splunk, against the mock in `docker/mock/` run in-process.
- `tests/`: integration tests on a real Splunk in Docker (`docker/`), against the mock Cloudflare;
  `e2e/`: Playwright tests of the Configuration page and the dashboards; `tests/live/`: the weekly
  real-API canary.
- CI: `.github/workflows/build-test.yaml`, using `livehybrid/deploy-splunk-app-action`.

## Support

Questions and problems: [GitHub issues](https://github.com/livehybrid/TA-cloudflare-traffic-analytics/issues).

## Licence

Apache License 2.0. See [LICENSE](LICENSE).

Not affiliated with or endorsed by Cloudflare, Inc. Cloudflare is a trademark of Cloudflare, Inc.
