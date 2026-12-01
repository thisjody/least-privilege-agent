"""Okta sign-in: OpenID Connect authorization code flow with PKCE.

The ID token is accepted only if its signature checks against a key the issuer publishes (JWKS), and its issuer,
audience, nonce and expiry are right. Anything else is a refused sign-in.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt

TRANSPORT: httpx.BaseTransport | None = None   # None = the real network; tests point this at a fake issuer


class SignInError(Exception):
    pass


def _same(a: Any, b: str) -> bool:
    return isinstance(a, str) and hmac.compare_digest(a.encode(), b.encode())


def verify_id_token(token: str, *, issuer: str, audience: str, nonce: str, jwks: dict, leeway: int = 60) -> dict:
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256":
            raise SignInError("the sign-in token uses an unexpected algorithm")
        match = [k for k in jwks.get("keys", []) if k.get("kid") == header.get("kid")]
        if len(match) != 1:
            raise SignInError("the sign-in token was not signed by a key the issuer publishes")
        key = jwt.PyJWK(match[0], algorithm="RS256").key
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=audience, issuer=issuer, leeway=leeway,
                            options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]})
    except (jwt.PyJWTError, AttributeError, TypeError) as e:
        raise SignInError(f"the sign-in token was refused: {e}") from e
    aud = claims["aud"]
    if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != audience:
        raise SignInError("the sign-in token was issued to another app")
    if not _same(claims["nonce"], nonce):
        raise SignInError("the sign-in token does not belong to this sign-in")
    return claims


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class OktaOIDC:
    def __init__(self, org_url: str, client_id: str, client_secret: str, base_url: str):
        if not (org_url and client_id and client_secret and base_url):
            raise RuntimeError("Okta sign-in needs OKTA_ORG_URL, OKTA_CLIENT_ID, OKTA_CLIENT_SECRET and LPA_BASE_URL.")
        self.issuer = org_url.rstrip("/")
        self.client_id, self.client_secret = client_id, client_secret
        self.redirect_uri = base_url.rstrip("/") + "/callback"
        self._meta: dict | None = None

    def _http(self) -> httpx.Client:
        return httpx.Client(timeout=10.0, transport=TRANSPORT)

    def meta(self) -> dict:
        if self._meta is None:
            try:
                with self._http() as h:
                    r = h.get(self.issuer + "/.well-known/openid-configuration")
                    r.raise_for_status()
                    m = r.json()
            except (httpx.HTTPError, ValueError) as e:
                raise SignInError(f"could not reach Okta: {e}") from e
            if not isinstance(m, dict) or m.get("issuer") != self.issuer:
                raise SignInError("Okta's published issuer does not match OKTA_ORG_URL")
            if not all(isinstance(m.get(k), str) for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")):
                raise SignInError("Okta's published settings are missing an endpoint")
            self._meta = m
        return self._meta

    def start(self, session: dict) -> str:
        """Remember state, nonce and the PKCE verifier in the signed session; return the Okta URL to send to."""
        state, nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(64)
        session["oidc"] = {"state": state, "nonce": nonce, "verifier": verifier}
        q = urlencode({"response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri,
                       "scope": "openid email profile groups", "state": state, "nonce": nonce,
                       "code_challenge": _b64url(hashlib.sha256(verifier.encode()).digest()),
                       "code_challenge_method": "S256"})
        return f"{self.meta()['authorization_endpoint']}?{q}"

    def finish(self, session: dict, params: dict) -> tuple[str, tuple[str, ...], str]:
        """Check the callback, trade the code for tokens, verify the ID token, and return who signed in, their Okta
        groups (the ``groups`` claim; empty if the app sends none) and their Okta user id (``sub``)."""
        pending = session.pop("oidc", None)
        if not isinstance(pending, dict):
            raise SignInError("no sign-in was in progress")
        if params.get("error"):
            raise SignInError(f"Okta said: {params.get('error')}")
        if not _same(params.get("state"), pending["state"]):
            raise SignInError("the sign-in reply does not match this browser")
        if not params.get("code"):
            raise SignInError("Okta sent no sign-in code")
        m = self.meta()
        try:
            with self._http() as h:
                r = h.post(m["token_endpoint"], auth=(self.client_id, self.client_secret),
                           data={"grant_type": "authorization_code", "code": params["code"],
                                 "redirect_uri": self.redirect_uri, "code_verifier": pending["verifier"]},
                           headers={"Accept": "application/json"})
                if r.status_code != 200:
                    raise SignInError("Okta refused the sign-in code")
                body = r.json()
                token = body.get("id_token") if isinstance(body, dict) else None
                k = h.get(m["jwks_uri"])
                k.raise_for_status()
                jwks = k.json()
        except (httpx.HTTPError, ValueError, KeyError) as e:
            raise SignInError(f"could not finish sign-in with Okta: {e}") from e
        if not isinstance(token, str):
            raise SignInError("Okta sent no ID token")
        claims = verify_id_token(token, issuer=self.issuer, audience=self.client_id, nonce=pending["nonce"],
                                 jwks=jwks)
        who = claims.get("preferred_username") or claims.get("email") or claims["sub"]
        g = claims.get("groups")
        member_of = tuple(x for x in g if isinstance(x, str)) if isinstance(g, list) else ()
        return str(who), member_of, str(claims["sub"])
