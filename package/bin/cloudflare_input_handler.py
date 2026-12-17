"""REST handler for the cloudflare_traffic input (globalConfig.json restHandlerClass).

On save it asks Cloudflare which zone data sets the chosen zones' plans provide, and
refuses a ticked set that no chosen zone can provide, for example
"Per-path requests: not available for example.com (not enabled on this plan)".
The Web Analytics sets are never refused (discovery, permissions and recent page
loads do not make an input invalid): their per-zone problems are logged as
warnings, and the run reports them again in the availability events. If
Cloudflare cannot be reached it logs a warning and lets the input save: the
collector skips unavailable sets per zone anyway. Invalid path regexes and
malformed account ids are refused. The token is never logged or put in a message.
"""
import import_declare_test  # noqa: F401  (puts the app's lib/ on sys.path)

import logging

import requests
from solnlib import conf_manager, log
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler
from splunktaucclib.rest_handler.error import RestError

import cloudflare_collector as cc
import cloudflare_sanitise as cs

APP = "TA-cloudflare-traffic-analytics"
REST_ROOT = "ta_cloudflare_traffic_analytics"


def _logger():
    lg = log.Logs().get_logger(REST_ROOT + "_input_validator")
    lg.setLevel(logging.INFO)
    return lg


def _token(session_key, account):
    cfm = conf_manager.ConfManager(
        session_key, APP, realm="__REST_CREDENTIAL__#{}#configs/conf-{}_account".format(APP, REST_ROOT))
    return (cfm.get_conf(REST_ROOT + "_account").get(account) or {}).get("api_token")


def check(session_key, payload, logger=None):
    """Raise RestError(400) for a set no chosen zone can provide or a bad regex; warn if Cloudflare is unreachable."""
    options = cc.Options.from_stanza(payload)
    bad_account = cc.invalid_account_tags(options.rum_account_tag)
    if bad_account:
        raise RestError(400, bad_account)
    for field in ("path_include_regex", "path_exclude_regex"):
        try:
            cs.compile_filter(getattr(options, field))
        except ValueError as exc:
            raise RestError(400, "%s: %s" % (field, exc))
    token = None
    safe = cc.Redactor(logger or _logger())
    try:
        token = _token(session_key, payload.get("account"))
        safe = cc.Redactor(logger or _logger(), token)
        warnings = []
        problems = cc.check_availability(cc.CloudflareClient(token, cc.api_base(), timeout=20),
                                         payload.get("zones"), options, warnings=warnings)
        for w in warnings:  # Web Analytics problems never refuse a save
            safe.warning("input check: %s", w)
    except (cc.CloudflareError, requests.RequestException) as exc:
        safe.warning("input check skipped, Cloudflare could not be asked: %s: %s", type(exc).__name__, str(exc)[:200])
        return
    except Exception as exc:  # never block a save on a bug in the check itself
        safe.warning("input check skipped: %s: %s", type(exc).__name__, str(exc)[:200])
        return
    if problems:
        raise RestError(400, cc.Redactor(None, token).redact("; ".join(problems)))


class CloudflareInputHandler(AdminExternalHandler):
    def create_hook(self, session_key, config_name, stanza_id, payload):
        check(session_key, payload)

    def edit_hook(self, session_key, config_name, stanza_id, payload):
        check(session_key, payload)
