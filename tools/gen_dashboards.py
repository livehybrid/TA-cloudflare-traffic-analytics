#!/usr/bin/env python3
"""Writes the Dashboard Studio dashboards in package/default/data/ui/views/.

The dashboards are generated so that the seven share one site dropdown, one
time picker and one layout grid. Edit this file, run it, and commit both:

    python3 tools/gen_dashboards.py

Every search starts with the macro `cloudflare_traffic_events`, which uses
`cloudflare_traffic_index` (index=cloudflare until you change it).
"""
import json
import pathlib

VIEWS = pathlib.Path(__file__).resolve().parent.parent / "package" / "default" / "data" / "ui" / "views"
B = '`cloudflare_traffic_events` site="$site$"'
W = 1440

LINKS = ("**More:** [Traffic over time](cloudflare_traffic_over_time) | [Countries](cloudflare_countries) | "
         "[Status and errors](cloudflare_status_errors) | [Threats](cloudflare_threats) | "
         "[Browsers and devices](cloudflare_browsers_devices) | [Cache](cloudflare_cache) | "
         "[Availability](cloudflare_availability) | [Request details](cloudflare_request_details) | "
         "[Pages](cloudflare_pages) | [Web Analytics](cloudflare_web_analytics) | "
         "[Performance and Core Web Vitals](cloudflare_performance)")
NOTE_AGG = ("Aggregate counts only: no paths, hosts, referrers, query strings or IP addresses are collected. "
            "Counts include bots and scanners; *page views* is the closest to people reading a site.")


def search(query, time=True):
    ds = {"type": "ds.search", "options": {"query": query}}
    if time:
        ds["options"]["queryParameters"] = {"earliest": "$tr.earliest$", "latest": "$tr.latest$"}
    return ds


def viz(kind, title, ds, options=None, description=None):
    v = {"type": kind, "dataSources": {"primary": ds}}
    if title:
        v["title"] = title
    if description:
        v["description"] = description
    if options:
        v["options"] = options
    return v


def markdown(text):
    return {"type": "splunk.markdown", "options": {"markdown": text}}


def choropleth(title, ds, value_field, description=None):
    return viz("splunk.map", title, ds, description=description, options={
        "center": [20, 0], "zoom": 1,
        "layers": [{
            "type": "choropleth",
            "source": "geo://default/world",
            "areaIds": "> primary | seriesByName('country')",
            "areaValues": "> primary | seriesByName('%s')" % value_field,
            "choroplethOpacity": 0.7,
            "choroplethEmptyAreaColor": "#E1E6EB",
            "tooltipHeaderField": "> primary | seriesByName('country')",
        }],
    })


def dashboard(name, title, description, rows, sites_macro="`cloudflare_traffic_events` dimension=total"):
    """rows: list of rows; each row a list of (id, height, visualization, data sources dict)."""
    data_sources = {"ds_sites": search(sites_macro + ' | stats count by site | sort site | fields site', time=False)}
    data_sources["ds_sites"]["options"]["queryParameters"] = {"earliest": "-30d@d", "latest": "now"}
    visualizations, structure = {}, []
    y = 0
    for row in rows:
        width = W // len(row)
        height = max(h for _, h, _, _ in row)
        for i, (vid, _, v, dss) in enumerate(row):
            visualizations[vid] = v
            data_sources.update(dss)
            structure.append({"item": vid, "type": "block",
                              "position": {"x": i * width, "y": y, "w": width if i < len(row) - 1 else W - i * width,
                                           "h": height}})
        y += height
    definition = {
        "title": title,
        "description": description,
        "dataSources": data_sources,
        "visualizations": visualizations,
        "inputs": {
            "input_tr": {"type": "input.timerange", "title": "Time range",
                         "options": {"token": "tr", "defaultValue": "-7d@h,now"}},
            "input_site": {"type": "input.dropdown", "title": "Site",
                           "options": {"token": "site", "defaultValue": "*",
                                       "items": [{"label": "All", "value": "*"}]},
                           "dataSources": {"primary": "ds_sites"},
                           "encoding": {"label": "primary[0]", "value": "primary[0]"}},
        },
        "layout": {"type": "absolute", "options": {"width": W, "height": y, "display": "auto-scale"},
                   "structure": structure, "globalInputs": ["input_tr", "input_site"]},
        "defaults": {},
    }
    xml = ('<dashboard version="2" theme="light">\n<label>%s</label>\n<description>%s</description>\n'
           '<definition><![CDATA[\n%s\n]]></definition>\n</dashboard>\n'
           % (title, description, json.dumps(definition, indent=1)))
    (VIEWS / (name + ".xml")).write_text(xml)


def one(vid, h, v, query):
    ds = "ds_" + vid
    v["dataSources"]["primary"] = ds
    return (vid, h, v, {ds: search(query)})


def single(vid, title, query):
    return one(vid, 120, viz("splunk.singlevalue", title, None), query)


def line(vid, title, query, h=320, options=None, description=None):
    return one(vid, h, viz("splunk.line", title, None, options, description), query)


def main():
    VIEWS.mkdir(parents=True, exist_ok=True)

    dashboard("cloudflare_overview", "Cloudflare traffic: overview",
              "Hourly aggregate Cloudflare traffic for each site.", [
                  [("v_note", 90, markdown("**Cloudflare traffic for each site, by hour.** " + NOTE_AGG), {})],
                  [("v_links", 60, markdown(LINKS), {})],
                  [single("kpi_req", "Requests", B + " dimension=total | stats sum(requests) as Requests"),
                   single("kpi_pv", "Page views", B + " dimension=total | stats sum(page_views) as \"Page views\""),
                   single("kpi_thr", "Threats", B + " dimension=total | stats sum(threats) as Threats"),
                   single("kpi_cache", "Requests served from cache (%)",
                          B + " dimension=total | stats sum(cached_requests) as c sum(requests) as r "
                              "| eval \"Cached %\"=round(100*c/r,1) | fields \"Cached %\"")],
                  [line("t_req", "Requests a day", B + " dimension=total | timechart span=1d sum(requests) by site",
                        h=260),
                   line("t_pv", "Page views a day", B + " dimension=total | timechart span=1d sum(page_views) by site",
                        h=260),
                   line("t_thr", "Threats a day", B + " dimension=total | timechart span=1d sum(threats) by site",
                        h=260)],
              ])

    dashboard("cloudflare_traffic_over_time", "Cloudflare traffic: over time",
              "Requests, page views and unique visitors an hour.", [
                  [("v_note", 70, markdown(
                      "**Unique visitors are counted per hour** by Cloudflare. The same visitor in two hours counts "
                      "twice, so do not add hours together for a daily or weekly figure."), {})],
                  [line("h_req", "Requests an hour", B + " dimension=total | timechart span=1h sum(requests) by site")],
                  [line("h_pv", "Page views an hour",
                        B + " dimension=total | timechart span=1h sum(page_views) by site")],
                  [line("h_uv", "Unique visitors an hour (not additive across hours)",
                        B + " dimension=total | timechart span=1h max(unique_visitors) by site")],
              ])

    country_reqs = (B + " dimension=country | stats sum(requests) as requests by value "
                    "| lookup cloudflare_country_iso2 code AS value OUTPUT country "
                    "| eval country=coalesce(country, value)")
    dashboard("cloudflare_countries", "Cloudflare traffic: countries",
              "Requests by visitor country (Cloudflare's exact hourly country counts).", [
                  [one("map", 520, choropleth("Requests by country", None, "requests"),
                       country_reqs + " | stats sum(requests) as requests by country "
                                      "| geom geo_countries featureIdField=country")],
                  [one("top", 420, viz("splunk.table", "Top countries", None),
                       country_reqs + " | stats sum(requests) as Requests by country | sort - Requests | head 25 "
                                      "| rename country as Country"),
                   one("trend", 420, viz("splunk.line", "Requests an hour, top 5 countries", None),
                       B + " dimension=country | lookup cloudflare_country_iso2 code AS value OUTPUT country "
                           "| eval country=coalesce(country, value) "
                           "| timechart span=1h limit=5 useother=true sum(requests) by country")],
              ])

    status = B + " dimension=status"
    dashboard("cloudflare_status_errors", "Cloudflare traffic: status and errors",
              "Responses by HTTP status class, and the error rate.", [
                  [single("kpi_4xx", "4xx rate (%)",
                          status + " | eval e=if(like(value,\"4%\"),requests,0) | stats sum(e) as e sum(requests) as r "
                                   "| eval \"4xx %\"=round(100*e/r,2) | fields \"4xx %\""),
                   single("kpi_5xx", "5xx rate (%)",
                          status + " | eval e=if(like(value,\"5%\"),requests,0) | stats sum(e) as e sum(requests) as r "
                                   "| eval \"5xx %\"=round(100*e/r,2) | fields \"5xx %\"")],
                  [one("classes", 340, viz("splunk.column", "Responses an hour by status class", None,
                                           {"stackMode": "stacked"}),
                       status + " | eval class=substr(value,1,1).\"xx\" | timechart span=1h sum(requests) by class")],
                  [line("rate", "Error rate an hour (%)",
                        status + " | eval e4=if(like(value,\"4%\"),requests,0), e5=if(like(value,\"5%\"),requests,0) "
                                 "| timechart span=1h sum(e4) as e4 sum(e5) as e5 sum(requests) as total "
                                 "| eval \"4xx %\"=round(100*e4/total,2), \"5xx %\"=round(100*e5/total,2) "
                                 "| fields _time \"4xx %\" \"5xx %\""),
                   one("codes", 320, viz("splunk.table", "Status codes", None),
                       status + " | stats sum(requests) as Requests by value | sort - Requests "
                                "| rename value as Status")],
              ])

    threats_by_country = (B + " dimension=country threats>0 | stats sum(threats) as threats by value "
                          "| lookup cloudflare_country_iso2 code AS value OUTPUT country "
                          "| eval country=coalesce(country, value)")
    dashboard("cloudflare_threats", "Cloudflare traffic: threats",
              "Requests Cloudflare classed as threats, over time and by country.", [
                  [line("thr", "Threats an hour", B + " dimension=total | timechart span=1h sum(threats) by site")],
                  [one("map", 480, choropleth("Threats by country", None, "threats"),
                       threats_by_country + " | stats sum(threats) as threats by country "
                                            "| geom geo_countries featureIdField=country"),
                   one("top", 480, viz("splunk.table", "Top countries by threats", None),
                       threats_by_country + " | stats sum(threats) as Threats by country | sort - Threats | head 25 "
                                            "| rename country as Country")],
              ])

    dashboard("cloudflare_browsers_devices", "Cloudflare traffic: browsers and devices",
              "Browsers from page views (exact); device types from Cloudflare's sampled data.", [
                  [("v_note", 70, markdown(
                      "Browsers come from Cloudflare's exact hourly page views. **Device types are sampled**: "
                      "Cloudflare estimates them from a sample of requests, so treat them as proportions."), {})],
                  [one("browsers", 380, viz("splunk.bar", "Page views by browser (top 10)", None),
                       B + " dimension=browser | stats sum(page_views) as \"Page views\" by value "
                           "| sort - \"Page views\" | head 10 | rename value as Browser"),
                   one("devices", 380, viz("splunk.pie", "Requests by device type (sampled)", None),
                       B + " dimension=device | stats sum(requests) as \"Requests (sampled)\" by value "
                           "| rename value as Device")],
                  [one("dev_t", 320, viz("splunk.column", "Requests an hour by device type (sampled)", None,
                                         {"stackMode": "stacked"}),
                       B + " dimension=device | timechart span=1h sum(requests) by value")],
              ])

    cache = (B + " dimension=total")
    dashboard("cloudflare_cache", "Cloudflare traffic: cache",
              "How much traffic Cloudflare served from its cache.", [
                  [line("ratio", "Served from cache an hour (%)",
                        cache + " | timechart span=1h sum(cached_requests) as c sum(requests) as r "
                                "sum(cached_bytes) as cb sum(bytes) as b "
                                "| eval \"Cached requests %\"=round(100*c/r,1), \"Cached bytes %\"=round(100*cb/b,1) "
                                "| fields _time \"Cached requests %\" \"Cached bytes %\"")],
                  [one("by_site", 360, viz("splunk.table", "By site", None),
                       cache + " | stats sum(cached_requests) as c sum(requests) as r sum(cached_bytes) as cb "
                               "sum(bytes) as b by site "
                               "| eval \"Cached requests %\"=round(100*c/r,1), \"Cached bytes %\"=round(100*cb/b,1), "
                               "\"Data served (MB)\"=round(b/1000000,1) "
                               "| table site \"Cached requests %\" \"Cached bytes %\" \"Data served (MB)\" "
                               "| rename site as Site"),
                   one("site_bar", 360, viz("splunk.bar", "Cached requests by site (%)", None),
                       cache + " | stats sum(cached_requests) as c sum(requests) as r by site "
                               "| eval \"Cached requests %\"=round(100*c/r,1) | fields site \"Cached requests %\"")],
              ])


def new_dashboards():
    """The 1.1.0 dashboards, one per optional data set."""
    av = '`cloudflare_availability` site="$site$"'
    dashboard("cloudflare_availability", "Cloudflare traffic: availability",
              "Which data sets each zone's plan provides.", [
                  [("v_note", 80, markdown(
                      "From the input's *Availability events* tick-box: one event per zone, data set and run. "
                      "If this is empty, tick it on an input. Unavailable sets are skipped by the input, with "
                      "the reason in its log."), {})],
                  [single("kpi_unavail", "Unavailable (zone, data set) pairs, latest run",
                          av + " | stats latest(available) as available by site data_set "
                               "| where available=\"false\" | stats count as Unavailable")],
                  [one("table", 480, viz("splunk.table", "Latest availability by zone and data set", None),
                       av + " | stats latest(available) as Available latest(reason) as Reason "
                            "latest(max_duration) as \"Max window (s)\" latest(not_older_than) as \"History (s)\" "
                            "latest(_time) as Checked by site data_set cloudflare_dataset "
                            "| eval Checked=strftime(Checked, \"%Y-%m-%d %H:%M\") "
                            "| rename site as Site, data_set as \"Data set\", cloudflare_dataset as \"Cloudflare dataset\"")],
              ], sites_macro="`cloudflare_availability`")

    d = '`cloudflare_traffic_details` site="$site$"'
    dashboard("cloudflare_request_details", "Cloudflare traffic: request details",
              "Content type, cache status, HTTP and TLS versions (sampled).", [
                  [("v_note", 60, markdown(
                      "From the input's *Request details* tick-box. Cloudflare samples these counts. "
                      "If this is empty, tick it on an input."), {})],
                  [one("ct", 340, viz("splunk.bar", "Requests by content type", None),
                       d + " dimension=content_type | stats sum(requests) as Requests by value | sort - Requests "
                           "| head 15 | rename value as \"Content type\""),
                   one("cache", 340, viz("splunk.pie", "Requests by cache status", None),
                       d + " dimension=cache_status | stats sum(requests) as Requests by value "
                           "| rename value as \"Cache status\"")],
                  [one("http", 320, viz("splunk.column", "HTTP version over time", None, {"stackMode": "stacked"}),
                       d + " dimension=http_protocol | timechart sum(requests) by value"),
                   one("tls", 320, viz("splunk.column", "TLS version over time", None, {"stackMode": "stacked"}),
                       d + " dimension=tls_protocol | timechart sum(requests) by value")],
                  [one("status", 300, viz("splunk.column", "Responses by status class", None, {"stackMode": "stacked"}),
                       d + " dimension=status_class | timechart sum(requests) by value")],
              ], sites_macro="`cloudflare_traffic_details`")

    pth = '`cloudflare_traffic_paths` site="$site$"'
    dashboard("cloudflare_pages", "Cloudflare traffic: pages",
              "Requests by path (sanitised; sampled).", [
                  [("v_note", 80, markdown(
                      "From the input's *Per-path requests* tick-box, which is **off by default**. If this "
                      "dashboard is empty, that set is off. Paths are sanitised before they are stored: query "
                      "strings are dropped and IDs and tokens become `:id`. Paths outside the top N are summed "
                      "as *(other)*."), {})],
                  [one("top", 420, viz("splunk.table", "Top paths", None),
                       pth + " | stats sum(requests) as Requests sum(visits) as Visits sum(bytes) as Bytes by path "
                             "| sort - Requests | head 50 | rename path as Path")],
                  [one("trend", 340, viz("splunk.line", "Requests over time, top 10 paths", None),
                       pth + " path!=\"(other)\" | timechart limit=10 useother=false sum(requests) by path")],
                  [one("status", 420, viz("splunk.table", "Status by path", None),
                       pth + " | stats sum(status_2xx) as 2xx sum(status_3xx) as 3xx sum(status_4xx) as 4xx "
                             "sum(status_5xx) as 5xx sum(requests) as Requests by path "
                             "| eval \"Error %\"=round(100*('4xx'+'5xx')/Requests,1) | sort - Requests | head 50 "
                             "| rename path as Path")],
              ], sites_macro="`cloudflare_traffic_paths`")

    w = '`cloudflare_rum_pageload` site="$site$"'
    dashboard("cloudflare_web_analytics", "Cloudflare traffic: Web Analytics",
              "Page views and visits from Cloudflare Web Analytics (real browsers).", [
                  [("v_note", 70, markdown(
                      "From the input's *Web Analytics page views* tick-box, which is **off by default** and needs "
                      "Web Analytics on the zone and the token permission Account Analytics Read. Paths are "
                      "sanitised; referrers are host names unless the input also keeps referrer paths."), {})],
                  [single("kpi_pv", "Page views", w + " dimension=device | stats sum(page_views) as \"Page views\""),
                   single("kpi_visits", "Visits", w + " dimension=device | stats sum(visits) as Visits")],
                  [line("pv_t", "Page views over time", w + " dimension=device | timechart sum(page_views) by site", h=300)],
                  [one("pages", 400, viz("splunk.table", "Top pages", None),
                       w + " dimension=path | stats sum(page_views) as \"Page views\" sum(visits) as Visits by value "
                           "| sort - \"Page views\" | head 25 | rename value as Page"),
                   one("refs", 400, viz("splunk.table", "Top referrers", None),
                       w + " dimension=referer | stats sum(page_views) as \"Page views\" by value "
                           "| sort - \"Page views\" | head 25 | rename value as Referrer")],
                  [one("countries", 340, viz("splunk.bar", "Countries", None),
                       w + " dimension=country | stats sum(page_views) as \"Page views\" by value "
                           "| sort - \"Page views\" | head 15 | rename value as Country"),
                   one("browsers", 340, viz("splunk.pie", "Browsers", None),
                       w + " dimension=browser | stats sum(page_views) as \"Page views\" by value"),
                   one("os", 340, viz("splunk.pie", "Operating systems", None),
                       w + " dimension=os | stats sum(page_views) as \"Page views\" by value"),
                   one("devices", 340, viz("splunk.pie", "Devices", None),
                       w + " dimension=device | stats sum(page_views) as \"Page views\" by value")],
              ], sites_macro="`cloudflare_rum_pageload`")

    pf = '`cloudflare_rum_performance` site="$site$"'
    vit = pf + " dataset=rum_web_vitals"
    dashboard("cloudflare_performance", "Cloudflare traffic: performance and Core Web Vitals",
              "Page load timings and Core Web Vitals from Cloudflare Web Analytics.", [
                  [("v_note", 70, markdown(
                      "From the input's *Web Analytics performance and Core Web Vitals* tick-box (off by default). "
                      "Percentiles are Cloudflare's per period; where sanitising merged several paths into one, "
                      "they are averaged by sample count (*merged*=true). Times are in milliseconds."), {})],
                  [line("vitals_t", "Core Web Vitals, 75th percentile (ms)",
                        vit + " path=\"(all)\" | timechart avg(largestContentfulPaintP75) as LCP "
                              "avg(interactionToNextPaintP75) as INP avg(firstInputDelayP75) as FID", h=300),
                   line("cls_t", "Cumulative Layout Shift, 75th percentile",
                        vit + " path=\"(all)\" | timechart avg(cumulativeLayoutShiftP75) as CLS", h=300)],
                  [one("shares", 420, viz("splunk.table", "Good, needs improvement and poor by page (%)", None),
                       vit + " path!=\"(all)\" | stats sum(lcpGood) as lg sum(lcpNeedsImprovement) as ln sum(lcpPoor) as lp "
                             "sum(lcpTotal) as lt sum(inpGood) as ig sum(inpPoor) as ip sum(inpTotal) as it "
                             "sum(clsGood) as cg sum(clsPoor) as cp sum(clsTotal) as ct "
                             "avg(largestContentfulPaintP75) as \"LCP p75\" avg(interactionToNextPaintP75) as \"INP p75\" "
                             "avg(cumulativeLayoutShiftP75) as \"CLS p75\" sum(samples) as Samples by path "
                             "| eval \"LCP good %\"=round(100*lg/lt,1), \"LCP needs improvement %\"=round(100*ln/lt,1), "
                             "\"LCP poor %\"=round(100*lp/lt,1), \"INP good %\"=round(100*ig/it,1), \"INP poor %\"=round(100*ip/it,1), "
                             "\"CLS good %\"=round(100*cg/ct,1), \"CLS poor %\"=round(100*cp/ct,1) "
                             "| sort - Samples | head 30 | fields path Samples \"LCP p75\" \"LCP good %\" "
                             "\"LCP needs improvement %\" \"LCP poor %\" \"INP p75\" \"INP good %\" \"INP poor %\" "
                             "\"CLS p75\" \"CLS good %\" \"CLS poor %\" | rename path as Page")],
                  [one("breakdown", 340, viz("splunk.column", "Page load breakdown, 75th percentile (ms)", None,
                                             {"stackMode": "stacked"}),
                       pf + " dataset=rum_performance path=\"(all)\" | timechart avg(dnsTimeP75) as DNS "
                            "avg(connectionTimeP75) as Connect avg(requestTimeP75) as Request "
                            "avg(responseTimeP75) as Response"),
                   line("load", "Page load and first paint, 75th percentile (ms)",
                        pf + " dataset=rum_performance path=\"(all)\" | timechart avg(pageLoadTimeP75) as \"Page load\" "
                             "avg(firstPaintP75) as \"First paint\" avg(firstContentfulPaintP75) as \"First contentful paint\"",
                        h=340)],
              ], sites_macro="`cloudflare_rum_performance`")


if __name__ == "__main__":
    main()
    new_dashboards()
