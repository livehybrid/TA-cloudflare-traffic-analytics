"""cloudflare_traffic input (globalConfig.json inputHelperModule; ucc-gen
generates bin/cloudflare_traffic.py, which calls validate_input and
stream_events here). The work is in cloudflare_collector.py; this file wires
it to Splunk: the account's token, the KV store checkpoints, the event writer
and the add-on's log file."""
import import_declare_test  # noqa: F401  (puts the app's lib/ on sys.path)

import logging

from solnlib import conf_manager, log
from solnlib.modular_input import checkpointer
from splunklib import modularinput as smi

import cloudflare_collector as cc

APP = "TA-cloudflare-traffic-analytics"
REST_ROOT = "ta_cloudflare_traffic_analytics"
# solnlib stores it as TA_cloudflare_traffic_analytics_checkpointer.
CHECKPOINT_COLLECTION = APP + "_checkpointer"
LOG_LEVELS = {"DEBUG": logging.DEBUG, "INFO": logging.INFO, "WARNING": logging.WARNING,
              "ERROR": logging.ERROR, "CRITICAL": logging.CRITICAL}


def logger_for_input():
    return log.Logs().get_logger(REST_ROOT + "_cloudflare_traffic")


def account_token(session_key, account_name):
    cfm = conf_manager.ConfManager(
        session_key, APP, realm="__REST_CREDENTIAL__#{}#configs/conf-{}_account".format(APP, REST_ROOT))
    account = cfm.get_conf(REST_ROOT + "_account").get(account_name)
    return (account or {}).get("api_token")


def truthy(value, default=True):
    if value is None or str(value).strip() == "":
        return default
    return str(value).strip().lower() in ("1", "true", "t", "yes", "y")


class KVCheckpoints:
    """cloudflare_collector's checkpoint interface over the KV store."""

    def __init__(self, session_key, server_uri):
        kwargs = {}
        if server_uri:
            from solnlib import utils
            scheme, host, port = utils.extract_http_scheme_host_port(server_uri)
            kwargs = {"scheme": scheme, "host": host, "port": port}
        self.kv = checkpointer.KVStoreCheckpointer(CHECKPOINT_COLLECTION, session_key, APP, **kwargs)

    def get(self, key):
        return self.kv.get(key)

    def set(self, key, value):
        self.kv.update(key, value)


def validate_input(definition: smi.ValidationDefinition):
    return


def stream_events(inputs: smi.InputDefinition, ew: smi.EventWriter):
    session_key = inputs.metadata["session_key"]
    server_uri = inputs.metadata.get("server_uri")
    logger = logger_for_input()
    try:
        level = conf_manager.get_log_level(logger=logger, session_key=session_key, app_name=APP,
                                           conf_name=REST_ROOT + "_settings")
        logger.setLevel(LOG_LEVELS.get(str(level or "").strip().upper(), logging.INFO))
    except Exception:  # the default level is fine if the settings cannot be read
        logger.setLevel(logging.INFO)

    for input_name, item in inputs.inputs.items():
        token = None
        safe = cc.Redactor(logger)
        try:
            token = account_token(session_key, item.get("account"))
            safe = cc.Redactor(logger, token)
            client = cc.CloudflareClient(token, cc.api_base())
            index = item.get("index") or "default"

            def write(events, sourcetype=cc.SOURCETYPE, index=index):
                for event in events:
                    ew.write_event(smi.Event(data=cc.event_json(event), index=index, sourcetype=sourcetype))

            # Keys the stanza lacks (an input saved by 1.0.0) take the 1.0.0 behaviour.
            done, failed = cc.run_input(client, input_name, item.get("zones"), cc.Options.from_stanza(item),
                                        KVCheckpoints(session_key, server_uri), write, safe)
            safe.info("input=%s finished: %d zone(s) written, %d failed", input_name, done, failed)
        except Exception as exc:
            safe.error("input=%s run failed: %s: %s", input_name, type(exc).__name__, str(exc)[:300])
