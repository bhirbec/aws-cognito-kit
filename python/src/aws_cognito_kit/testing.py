"""A user pool for tests: a local RSA key, the key set it would publish, and tokens signed with
it. Nothing here talks to AWS, and no token it makes is accepted by a real pool.

  pool = FakeUserPool()
  verifier = CognitoVerifier(pool.config(token_use="id"), fetch=pool.fetch)
  claims = verifier.verify(pool.token("id", sub="user-1"))
"""

import base64
import json
import time
from collections.abc import Mapping
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from . import CognitoConfig, TokenUse

__all__ = ["FakeUserPool"]


def _b64(number: int) -> str:
  raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
  return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class FakeUserPool:
  """`fetch` stands in for the HTTP call to the pool's `jwks.json`: it counts its calls and
  fails while `offline` is true."""

  __test__ = False  # not a pytest class, whatever its name starts with

  def __init__(
    self,
    region: str = "us-east-1",
    user_pool_id: str = "us-east-1_EXAMPLE",
    client_id: str = "exampleclientid",
  ):
    self.region = region
    self.user_pool_id = user_pool_id
    self.client_id = client_id
    self.issuer = f"https://cognito-idp.{region}.amazonaws.com/{user_pool_id}"
    self.fetches = 0
    self.offline = False
    self._keys: dict[str, rsa.RSAPrivateKey] = {}
    self._made = 0
    self.kid = self.rotate()

  def rotate(self, *, keep_previous: bool = True, bits: int = 2048) -> str:
    """Start signing with a new key, as Cognito does. Returns its key id."""
    if not keep_previous:
      self._keys.clear()
    self._made += 1
    self.kid = f"test-key-{self._made}-{bits}"
    self._keys[self.kid] = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return self.kid

  def jwks(self) -> dict[str, list[dict[str, str]]]:
    keys = []
    for kid, key in self._keys.items():
      numbers = key.public_key().public_numbers()
      keys.append(
        {
          "kty": "RSA",
          "use": "sig",
          "alg": "RS256",
          "kid": kid,
          "n": _b64(numbers.n),
          "e": _b64(numbers.e),
        }
      )
    return {"keys": keys}

  def fetch(self, url: str) -> Mapping[str, Any]:
    self.fetches += 1
    if self.offline:
      raise OSError("network is unreachable")
    return self.jwks()

  def config(self, token_use: TokenUse, **overrides: Any) -> CognitoConfig:
    values: dict[str, Any] = {
      "region": self.region,
      "user_pool_id": self.user_pool_id,
      "client_ids": (self.client_id,),
      "token_use": token_use,
    }
    return CognitoConfig(**{**values, **overrides})

  def claims(
    self, use: TokenUse = "id", *, sub: str = "user-1", now: float | None = None
  ) -> dict[str, Any]:
    """The claims Cognito puts in an ID or an access token."""
    issued = int(time.time() if now is None else now)
    claims: dict[str, Any] = {
      "sub": sub,
      "iss": self.issuer,
      "token_use": use,
      "iat": issued,
      "auth_time": issued,
      "exp": issued + 3600,
      "jti": f"jti-{sub}-{use}",
    }
    if use == "id":
      claims |= {
        "aud": self.client_id,
        "cognito:username": sub,
        "email": f"{sub}@example.com",
        "email_verified": True,
      }
    else:
      claims |= {
        "client_id": self.client_id,
        "username": sub,
        "scope": "aws.cognito.signin.user.admin",
      }
    return claims

  def token(
    self,
    use: TokenUse = "id",
    *,
    sub: str = "user-1",
    now: float | None = None,
    kid: str | None = None,
    headers: Mapping[str, Any] | None = None,
    **claims: Any,
  ) -> str:
    """A signed token. Keyword arguments replace claims; a claim set to None is left out."""
    payload = {**self.claims(use, sub=sub, now=now), **claims}
    payload = {name: value for name, value in payload.items() if value is not None}
    signing_kid = kid or self.kid
    # Signed at the JWS layer, which takes any payload: tests need claims of the wrong type too.
    return jwt.PyJWS().encode(
      json.dumps(payload).encode("utf-8"),
      self._keys[signing_kid if signing_kid in self._keys else self.kid],
      algorithm="RS256",
      headers={"typ": "JWT", "kid": signing_kid, **(headers or {})},
    )
