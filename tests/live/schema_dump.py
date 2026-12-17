#!/usr/bin/env python3
"""Discovery (temporary): print the Cloudflare GraphQL types the add-on needs, by introspection.
Prints field names and types only; never the token, zone names or site hostnames."""
import json
import os
import urllib.request

TOKEN = os.environ["CF_API_TOKEN"]
API = "https://api.cloudflare.com/client/v4"


def call(path, body=None):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode() if body else None,
                                 headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.load(e)
        except Exception:
            return e.code, {}


def tname(t):
    out = ""
    while t:
        out += t["kind"][0] if t["kind"] in ("LIST", "NON_NULL") else ""
        if t.get("name"):
            return out + ":" + t["name"]
        t = t.get("ofType")
    return out


Q = """{__schema{types{name fields{name args{name type{kind name ofType{kind name ofType{kind name}}}}
 type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}
 inputFields{name type{kind name ofType{kind name ofType{kind name}}}}}}}"""
st, data = call("/graphql", {"query": Q})
print("introspection HTTP", st, "errors", (data.get("errors") or [])[:2])
types = {t["name"]: t for t in (data.get("data") or {}).get("__schema", {}).get("types", [])}
print("types:", len(types))
WANT = ("ZoneHttpRequestsAdaptiveGroups", "ZoneHttpRequests1hGroups", "AccountRum", "ZoneSettings",
        "AccountSettings", "Settings", "ZoneHttpRequestsAdaptiveGroupsFilter", "AccountRumPageloadEventsAdaptiveGroupsFilter")
for name in sorted(types):
    if any(name.startswith(w) for w in WANT) or name in ("account", "zone", "Account", "Zone", "Viewer", "viewer"):
        t = types[name]
        fields = t.get("fields") or t.get("inputFields") or []
        if name.endswith("Filter_InputObject") or name.endswith("Filter"):
            print("##", name, len(fields), "fields (filter):", " ".join(f["name"] for f in fields)[:6000])
            continue
        print("##", name)
        for f in fields:
            args = ",".join(a["name"] for a in (f.get("args") or []))
            print("   ", f["name"], tname(f["type"]), ("(" + args + ")") if args else "")

# Settings node for a zone and an account, and REST discovery (counts and keys only)
st, z = call("/zones?per_page=5")
zones = z.get("result") or []
print("zones HTTP", st, "count", len(zones))
st, a = call("/accounts?per_page=5")
accts = a.get("result") or []
print("accounts HTTP", st, "count", len(accts), "errors", [e.get("message") for e in a.get("errors") or []][:2])
if accts:
    aid = accts[0]["id"]
    st, s = call("/accounts/%s/rum/site_info/list?per_page=50" % aid)
    res = s.get("result") or []
    print("rum site_info HTTP", st, "count", len(res), "errors", [e.get("message") for e in s.get("errors") or []][:2])
    if res:
        r0 = res[0]
        print("rum site keys", sorted(r0.keys()))
        print("rum site ruleset keys", sorted((r0.get("ruleset") or {}).keys()))
        print("rum sites with zone_tag", sum(1 for r in res if (r.get("ruleset") or {}).get("zone_tag")))
    # a tiny RUM query to see the permission answer
    q = """query($a:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){
      rumPageloadEventsAdaptiveGroups(limit:1, filter:{datetime_geq:$s, datetime_lt:$e}){count}}}}"""
    import datetime
    e = datetime.datetime.now(datetime.timezone.utc).replace(minute=0, second=0, microsecond=0)
    st, r = call("/graphql", {"query": q, "variables": {"a": aid, "s": (e - datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                                        "e": e.strftime("%Y-%m-%dT%H:%M:%SZ")}})
    print("rum query HTTP", st, "errors", [x.get("message") for x in (r.get("errors") or [])][:3],
          "rows", len((((r.get("data") or {}).get("viewer") or {}).get("accounts") or [{}])[0].get("rumPageloadEventsAdaptiveGroups") or []) if r.get("data") else None)
    qs = """query($a:String!){viewer{accounts(filter:{accountTag:$a}){settings{
      rumPageloadEventsAdaptiveGroups{enabled maxDuration notOlderThan maxNumberOfFields maxPageSize availableFields}
      rumPerformanceEventsAdaptiveGroups{enabled maxDuration notOlderThan}
      rumWebVitalsEventsAdaptiveGroups{enabled maxDuration notOlderThan}}}}}"""
    st, r = call("/graphql", {"query": qs, "variables": {"a": aid}})
    print("account settings HTTP", st, json.dumps(r)[:1500])
if zones:
    qz = """query($z:String!){viewer{zones(filter:{zoneTag:$z}){settings{
      httpRequests1hGroups{enabled maxDuration notOlderThan maxNumberOfFields maxPageSize}
      httpRequestsAdaptiveGroups{enabled maxDuration notOlderThan maxNumberOfFields maxPageSize availableFields}}}}}"""
    st, r = call("/graphql", {"query": qz, "variables": {"z": zones[0]["id"]}})
    print("zone settings HTTP", st, json.dumps(r)[:3000])
