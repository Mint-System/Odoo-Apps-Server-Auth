{
    "name": "Auth Keycloak Session",
    "summary": """
        Exchange a Keycloak access token for an Odoo session.
    """,
    "author": "Mint System GmbH",
    "website": "https://www.mint-system.ch/",
    "category": "Technical",
    "version": "18.0.1.0.0",
    "license": "AGPL-3",
    "depends": ["web", "auth_oauth", "auth_oauth_login_field"],
    "data": [
        "data/ir_config_parameter.xml",
    ],
    "installable": True,
    "application": False,
    "auto_install": False,
}
