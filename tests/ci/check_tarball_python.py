#!/usr/bin/env python3
"""Fail unless every Python entry point in the SHIPPED tarball declares python.required = 3.13.

Reads dist/<app>-<version>.tar.gz itself (the file the release publishes), not package/ or
globalConfig.json: ucc-gen writes the REST handler stanzas of restmap.conf at build time, so a
source check cannot see them. A stanza without python.required runs on whatever Python splunkd
defaults to, and the libraries in lib/ are vendored for 3.13 only.

Checked: every scheme stanza of default/inputs.conf, every restmap.conf stanza with
handlertype = python and every Python [script:...] stanza, and every stanza of commands.conf
and alert_actions.conf that runs Python. Each must carry python.required = 3.13 and
python.version = python3.

The entry points this add-on is known to have (EXPECTED) must be found, so the check cannot
pass by reading nothing: a tarball whose layout changed, or a parser that skips every stanza,
fails here rather than reporting "all 0 stanzas OK".

usage: check_tarball_python.py <tarball> [<tarball> ...]
"""
import configparser
import sys
import tarfile

APP = "TA-cloudflare-traffic-analytics"
WANT = "3.13"
EXPECTED = {
    ("inputs.conf", "cloudflare_traffic"),
    ("restmap.conf", "admin_external:ta_cloudflare_traffic_analytics_account"),
    ("restmap.conf", "admin_external:ta_cloudflare_traffic_analytics_settings"),
    ("restmap.conf", "admin_external:ta_cloudflare_traffic_analytics_cloudflare_traffic"),
}
CONFS = ("inputs.conf", "restmap.conf", "commands.conf", "alert_actions.conf")


def parse(raw):
    c = configparser.ConfigParser(interpolation=None, strict=False)
    c.optionxform = str
    c.read_string(raw)
    return c


def runs_python(conf, c, s):
    if conf == "inputs.conf":
        return "://" not in s  # instance stanzas inherit from the scheme stanza
    if conf == "restmap.conf":
        if c.get(s, "handlertype", fallback="") == "python":
            return True
        if not s.startswith("script:"):
            return False
        script = c.get(s, "script", fallback="")
        return script.lower().endswith(".py") or not script or bool(c.get(s, "handler", fallback=""))
    if conf == "commands.conf":
        return c.get(s, "filename", fallback="").lower().endswith(".py") or \
            c.get(s, "python.version", fallback="") != ""
    if conf == "alert_actions.conf":
        return c.get(s, "is_custom", fallback="0").strip() in ("1", "true") and \
            c.get(s, "alert.execute.cmd", fallback="").lower() in ("", "python")
    return False


def problems(path):
    bad, seen = [], set()
    with tarfile.open(path) as tar:
        roots = {n.split("/")[0] for n in tar.getnames()}
        if roots != {APP}:
            return [f"{path}: top level is {sorted(roots)}, want [{APP!r}]"]
        for conf in CONFS:
            try:
                raw = tar.extractfile(f"{APP}/default/{conf}").read().decode()
            except KeyError:
                continue
            c = parse(raw)
            for s in c.sections():
                if not runs_python(conf, c, s):
                    continue
                seen.add((conf, s))
                req = c.get(s, "python.required", fallback=None)
                ver = c.get(s, "python.version", fallback=None)
                if req != WANT or ver != "python3":
                    bad.append(f"{conf} [{s}]: python.required = {req!r}, python.version = {ver!r} "
                               f"(want {WANT!r} and 'python3')")
    for conf, s in sorted(EXPECTED - seen):
        bad.append(f"{conf} [{s}] is not in the tarball as a Python entry point, so it was never checked")
    print(f"{path}: {len(seen)} Python entry point(s) checked")
    return bad


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    errors = [e for p in sys.argv[1:] for e in problems(p)]
    for e in errors:
        print("::error::" + e)
    sys.exit(1 if errors else 0)
