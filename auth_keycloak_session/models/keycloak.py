import base64
import binascii
import json
import logging
import time

import requests

from odoo import _, api, models
from odoo.exceptions import AccessDenied

_logger = logging.getLogger(__name__)

# Config parameters consumed by this module.
PARAM_ISSUER = "auth_keycloak_session.issuer"
PARAM_AUDIENCE = "auth_keycloak_session.audience"
PARAM_JWKS_URL = "auth_keycloak_session.jwks_url"
PARAM_ENABLED = "auth_keycloak_session.enabled"

CACHE_TTL = 300


class KeycloakToken(models.AbstractModel):
    """Validate Keycloak access tokens (JWT) and return their claims."""

    _name = "keycloak.token"
    _description = "Keycloak Access Token"

    # Cache of the downloaded JWKS. A worker reuses it for CACHE_TTL seconds.
    _jwks_cache = {"url": None, "fetched": 0.0, "keys": {}}

    @api.model
    def _get_param(self, key, default=""):
        return self.env["ir.config_parameter"].sudo().get_param(key, default)

    @api.model
    def _get_jwks(self, jwks_url):
        cache = self._jwks_cache
        now = time.time()
        if cache["url"] == jwks_url and cache["keys"] and now - cache["fetched"] < CACHE_TTL:
            return cache["keys"]

        response = requests.get(jwks_url, timeout=10)
        response.raise_for_status()
        keys = {key["kid"]: key for key in response.json().get("keys", []) if key.get("kid")}
        cache.update(url=jwks_url, fetched=now, keys=keys)
        return keys

    @api.model
    def _decode_segment(self, segment):
        padding = "=" * (-len(segment) % 4)
        return json.loads(base64.urlsafe_b64decode(segment + padding))

    @api.model
    def _rsa_public_key(self, jwk):
        """Build a PEM public key from RSA modulus and exponent."""
        n = int.from_bytes(base64.urlsafe_b64decode(jwk["n"] + "=" * (-len(jwk["n"]) % 4)), "big")
        e = int.from_bytes(base64.urlsafe_b64decode(jwk["e"] + "=" * (-len(jwk["e"]) % 4)), "big")

        def der_length(length):
            if length < 0x80:
                return bytes([length])
            encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
            return bytes([0x80 | len(encoded)]) + encoded

        def der(tag, payload):
            return bytes([tag]) + der_length(len(payload)) + payload

        def der_integer(value):
            raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
            return der(0x02, raw)

        rsa_public_key = der(0x30, der_integer(n) + der_integer(e))
        bit_string = der(0x03, b"\x00" + rsa_public_key)
        algorithm = bytes.fromhex("300d06092a864886f70d0101010500")
        pem = base64.b64encode(der(0x30, algorithm + bit_string))
        lines = [pem[i : i + 64] for i in range(0, len(pem), 64)]
        return b"-----BEGIN PUBLIC KEY-----\n" + b"\n".join(lines) + b"\n-----END PUBLIC KEY-----\n"

    @api.model
    def _verify_signature(self, signing_input, signature, jwk):
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.primitives.serialization import load_pem_public_key
        except ImportError:
            _logger.error("The cryptography package is required to verify Keycloak tokens.")
            return False

        if jwk.get("alg", "RS256") != "RS256":
            _logger.warning("Unsupported Keycloak token algorithm %s", jwk.get("alg"))
            return False

        try:
            public_key = load_pem_public_key(self._rsa_public_key(jwk))
            public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        except Exception as error:  # invalid signature
            _logger.info("Keycloak token signature rejected: %s", error)
            return False
        return True

    @api.model
    def validate(self, token):
        """Return the token claims or raise AccessDenied."""
        if self._get_param(PARAM_ENABLED, "True") != "True":
            raise AccessDenied(_("Keycloak session exchange is disabled."))

        issuer = self._get_param(PARAM_ISSUER).rstrip("/")
        jwks_url = self._get_param(PARAM_JWKS_URL)
        if not issuer or not jwks_url:
            raise AccessDenied(_("The Keycloak issuer is not configured."))

        try:
            header_segment, payload_segment, signature_segment = token.split(".")
            header = self._decode_segment(header_segment)
            claims = self._decode_segment(payload_segment)
            signature = base64.urlsafe_b64decode(signature_segment + "=" * (-len(signature_segment) % 4))
        except (ValueError, binascii.Error, json.JSONDecodeError):
            raise AccessDenied(_("Malformed access token."))

        jwk = self._get_jwks(jwks_url).get(header.get("kid"))
        if not jwk:
            raise AccessDenied(_("Unknown token signing key."))

        signing_input = f"{header_segment}.{payload_segment}".encode()
        if not self._verify_signature(signing_input, signature, jwk):
            raise AccessDenied(_("Invalid token signature."))

        if claims.get("iss", "").rstrip("/") != issuer:
            raise AccessDenied(_("Invalid token issuer."))
        if claims.get("exp", 0) < int(time.time()):
            raise AccessDenied(_("The access token has expired."))

        # Keycloak puts the client in azp and aud may be a list (audience mapper).
        audience = self._get_param(PARAM_AUDIENCE)
        if audience:
            aud = claims.get("aud") or []
            aud = aud if isinstance(aud, list) else [aud]
            if audience not in aud and claims.get("azp") != audience:
                raise AccessDenied(_("Invalid token audience."))

        if not claims.get("sub"):
            raise AccessDenied(_("Missing token subject."))

        return claims

    @api.model
    def find_user(self, claims, token):
        """Match the token claims against an Odoo user."""
        users = self.env["res.users"].sudo()
        oauth_uid = claims["sub"]

        user = users.search([("oauth_uid", "=", oauth_uid)], limit=1)
        if user:
            return user

        for value in (claims.get("login"), claims.get("preferred_username"), claims.get("email")):
            if value:
                user = users.search([("login", "=", value)], limit=1)
                if user:
                    user.write({"oauth_uid": oauth_uid, "oauth_access_token": token})
                    return user

        return users.browse()
