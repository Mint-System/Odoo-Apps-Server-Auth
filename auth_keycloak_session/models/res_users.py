from odoo import models


class ResUsers(models.Model):
    _inherit = "res.users"

    def _get_session_token_fields(self):
        # The exchange endpoint (re)sets the cookie from the Keycloak token.
        return super()._get_session_token_fields() | {"oauth_access_token"}
