"""REST handler for Configuration > Account (globalConfig.json restHandlerClass).

Checks the API token with Cloudflare (GET /user/tokens/verify, status
"active") before the account is saved, so a mistyped or revoked token is
refused on the Configuration page instead of failing every input run. An edit
that leaves the token unchanged (the page sends the mask back) is not checked
again. The token is never logged or put in an error message.
"""
import import_declare_test  # noqa: F401  (puts the app's lib/ on sys.path)

from splunktaucclib.rest_handler.admin_external import AdminExternalHandler
from splunktaucclib.rest_handler.error import RestError

import cloudflare_collector as cc

MASKS = ("", "******", "********")


class CloudflareAccountHandler(AdminExternalHandler):
    """splunktaucclib calls create_hook and edit_hook before it writes the account."""

    @staticmethod
    def _check_token(payload):
        token = (payload.get("api_token") or "").strip()
        if token in MASKS:
            return
        try:
            base = cc.api_base()
        except cc.CloudflareError as exc:
            raise RestError(400, str(exc))
        problem = cc.verify_token(token, base)
        if problem:
            raise RestError(400, problem)

    def create_hook(self, session_key, config_name, stanza_id, payload):
        self._check_token(payload)

    def edit_hook(self, session_key, config_name, stanza_id, payload):
        self._check_token(payload)
