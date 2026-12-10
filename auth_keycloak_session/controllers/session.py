import logging

import odoo
from odoo import _, http
from odoo.http import request
from odoo.modules.registry import Registry
from odoo.service import security

_logger = logging.getLogger(__name__)


class KeycloakSession(http.Controller):
    """Exchange a Keycloak bearer token for an Odoo session cookie.

    The route is served without a database (server-wide module), so it opens
    the registry and environment itself. The app calls it with an
    ``Authorization: Bearer <token>`` header and receives a ``session_id``
    cookie for the linked Odoo user.
    """

    def _bearer_token(self):
        authorization = request.httprequest.headers.get("Authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None
        return token.strip()

    def _error(self, message, status=401):
        return request.make_json_response(
            {"error": "invalid_token", "error_description": message},
            status=status,
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )

    @http.route(
        "/keycloak/session",
        type="http",
        auth="none",
        methods=["POST"],
        csrf=False,
    )
    def create_session(self, **_kwargs):
        token = self._bearer_token()
        if not token:
            return self._error(_("Missing bearer token."))

        dbname = request.session.db or odoo.tools.config["db_name"]
        if not dbname:
            return self._error(_("The Odoo database is not configured."), status=500)

        with Registry(dbname).cursor() as cr:
            env = odoo.api.Environment(cr, odoo.SUPERUSER_ID, {})
            keycloak = env["keycloak.token"]

            try:
                claims = keycloak.validate(token)
            except Exception as error:
                _logger.info("Keycloak token rejected: %s", error)
                return self._error(str(error))

            user = keycloak.find_user(claims, token)
            if not user or not user.active:
                _logger.info("No Odoo user for Keycloak subject %s", claims["sub"])
                return self._error(_("No Odoo user is linked to this Keycloak identity."), status=403)

            request.session.db = dbname
            request.session.uid = user.id
            request.session.login = user.login
            request.session.session_token = security.compute_session_token(request.session, env)
            user._update_last_login()
            cr.commit()

            _logger.info("Keycloak user %s signed in as Odoo user %s.", claims["sub"], user.login)
            result = {
                "uid": user.id,
                "login": user.login,
                "name": user.name,
                "company": user.company_id.name,
            }

        return request.make_json_response(result)
