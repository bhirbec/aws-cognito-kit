"""Tokens with the verdict both verifiers must reach, as one JSON document.

The Python and Go packages promise the same answer, with the same code, for the same token. This
builds the tokens once (locally signed: nothing here is a real Cognito token), Python checks them
in test_vectors.py, and `scripts/cross-check` hands the same file to the Go tests.

  uv run python tests/vectors.py out.json
"""

import json
import sys
from typing import Any

import jwt

from aws_cognito_kit.testing import FakeUserPool

NOW = 1_800_000_000


def pool_sign_raw(pool: FakeUserPool, payload: bytes) -> str:
  """A correctly signed token whose payload is these bytes, whatever they are."""
  return jwt.PyJWS().encode(
    payload, pool._keys[pool.kid], algorithm="RS256", headers={"kid": pool.kid}
  )


def build() -> dict[str, Any]:
  pool = FakeUserPool()
  cases: list[dict[str, str]] = []

  def case(name: str, use: str, token: str, expect: str) -> None:
    cases.append({"name": name, "token_use": use, "token": token, "expect": expect})

  def signed(use: str, **claims: Any) -> str:
    return pool.token(use, now=NOW, **claims)  # type: ignore[arg-type]

  other_pool = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_OTHER"
  header, payload, signature = signed("id").split(".")

  case("an ID token, to an API that takes ID tokens", "id", signed("id"), "ok")
  case("an access token, to an API that takes access tokens", "access", signed("access"), "ok")
  google = [{"providerName": "Google", "providerType": "Google", "userId": "1000000001"}]
  case(
    "an ID token Cognito issued to a user who came through Google",
    "id",
    signed("id", identities=google, **{"cognito:username": "google_1000000001"}),
    "ok",
  )
  case(
    "an access token Cognito issued to a user who came through Google",
    "access",
    signed("access", username="google_1000000001", scope="openid email"),
    "ok",
  )
  case(
    "Google's own ID token, for the Google client, is not the pool's",
    "id",
    signed("id", iss="https://accounts.google.com", aud="1-example.apps.googleusercontent.com"),
    "invalid_issuer",
  )
  case("at the very second of expiry", "id", signed("id", exp=NOW), "ok")
  case("a fractional expiry still in the future", "id", signed("id", exp=NOW + 0.5), "ok")
  case("nbf already passed", "id", signed("id", nbf=NOW - 1), "ok")

  case(
    "an access token, to an API that takes ID tokens", "id", signed("access"), "invalid_token_use"
  )
  case(
    "an ID token, to an API that takes access tokens", "access", signed("id"), "invalid_token_use"
  )
  case("no token_use", "id", signed("id", token_use=None), "invalid_token_use")
  case("a token_use that is neither", "id", signed("id", token_use="refresh"), "invalid_token_use")

  case(
    "an ID token for another app client",
    "id",
    signed("id", aud="another-client"),
    "invalid_audience",
  )
  case(
    "an access token for another app client",
    "access",
    signed("access", client_id="another-client"),
    "invalid_audience",
  )
  case(
    "an ID token with no aud but our client_id",
    "id",
    signed("id", aud=None, client_id=pool.client_id),
    "invalid_audience",
  )
  case(
    "an access token with no client_id but our aud",
    "access",
    signed("access", client_id=None, aud=pool.client_id),
    "invalid_audience",
  )
  case("aud as a list", "id", signed("id", aud=[pool.client_id]), "invalid_audience")
  case("aud as a number", "id", signed("id", aud=12345), "invalid_audience")

  case("another pool's issuer", "id", signed("id", iss=other_pool), "invalid_issuer")
  case(
    "our issuer with a trailing slash", "id", signed("id", iss=pool.issuer + "/"), "invalid_issuer"
  )
  case("no issuer", "id", signed("id", iss=None), "invalid_issuer")
  case("an issuer that is not a string", "id", signed("id", iss=42), "invalid_issuer")

  case("one second past expiry", "id", signed("id", exp=NOW - 1), "token_expired")
  case("expired long ago", "access", signed("access", exp=NOW - 86_400), "token_expired")
  case("not valid yet", "id", signed("id", nbf=NOW + 600), "token_not_yet_valid")

  case("no expiry", "id", signed("id", exp=None), "missing_claim")
  case("an expiry that is a string", "id", signed("id", exp="1900000000"), "missing_claim")
  case("an expiry that is a boolean", "id", signed("id", exp=True), "missing_claim")
  case("no subject", "id", signed("id", sub=None), "missing_claim")
  case("a subject that is a number", "id", signed("id", sub=7), "missing_claim")
  case("an empty subject", "id", signed("id", sub=""), "missing_claim")

  # When several things are wrong, both verifiers must name the same one.
  case(
    "expired, wrong issuer and wrong token_use",
    "id",
    signed("access", exp=NOW - 1, iss=other_pool),
    "token_expired",
  )
  case("wrong issuer and wrong token_use", "id", signed("access", iss=other_pool), "invalid_issuer")
  case(
    "wrong token_use and wrong client",
    "id",
    signed("access", client_id="another-client"),
    "invalid_token_use",
  )
  case(
    "wrong client and no subject",
    "id",
    signed("id", aud="another-client", sub=None),
    "invalid_audience",
  )

  forged = signed("id", sub="admin").split(".")[1]
  case(
    "a payload swapped under a real signature",
    "id",
    f"{header}.{forged}.{signature}",
    "invalid_signature",
  )
  case(
    "a damaged signature", "id", f"{header}.{payload}.{signature[:-6]}AAAAAA", "invalid_signature"
  )
  case("RS256 with an empty signature", "id", f"{header}.{payload}.", "invalid_signature")
  case(
    "a key id the pool never published",
    "id",
    pool.token("id", now=NOW, kid="made-up"),
    "unknown_key",
  )

  claims = pool.claims("id", now=NOW)
  unsigned = jwt.encode(claims, None, algorithm="none", headers={"kid": pool.kid})  # pyright: ignore[reportArgumentType]
  case("alg none", "id", unsigned, "unsupported_algorithm")
  case("alg none claiming a signature", "id", unsigned + "c2lnbmVk", "unsupported_algorithm")
  hmac = jwt.encode(
    claims, "the-public-key-as-a-shared-secret-000", algorithm="HS256", headers={"kid": pool.kid}
  )
  case("HS256 keyed with a guessable secret", "id", hmac, "unsupported_algorithm")
  case(
    "RS256 header on an HS256 signature",
    "id",
    f"{header}.{hmac.split('.')[1]}.{hmac.split('.')[2]}",
    "invalid_signature",
  )

  case(
    "no key id",
    "id",
    jwt.encode(claims, pool._keys[pool.kid], algorithm="RS256"),
    "malformed_token",
  )
  for name, token in {
    "an empty string": "",
    "one part": "abc",
    "two parts": "a.b",
    "three parts of nothing": "a.b.c",
    "five parts": "....",
    "a header that is not JSON": "bm90LWpzb24.e30.c2ln",
    "a payload that is not JSON": f"{header}.bm90LWpzb24.{signature}",
  }.items():
    case(
      name,
      "id",
      token,
      "malformed_token" if name != "a payload that is not JSON" else "invalid_signature",
    )

  # One token has one spelling: nothing that merely decodes to a valid token is accepted.
  good = signed("id")
  case("a valid token with a newline after it", "id", good + "\n", "malformed_token")
  case("a valid token with a space before it", "id", " " + good, "malformed_token")
  case(
    "a stray character inside the signature",
    "id",
    f"{header}.{payload}.{signature[:40]}!{signature[40:]}",
    "malformed_token",
  )
  case("base64 padding on the signature", "id", good + "==", "malformed_token")
  case(
    "standard base64 instead of base64url",
    "id",
    f"{header}.{payload}.{signature.replace('-', '+').replace('_', '/')}",
    "malformed_token" if ("-" in signature or "_" in signature) else "ok",
  )
  case("a fourth part", "id", good + ".extra", "malformed_token")
  case(
    "a payload that is JSON but not an object",
    "id",
    pool_sign_raw(pool, b"[1, 2, 3]"),
    "malformed_token",
  )
  case("a payload that is JSON null", "id", pool_sign_raw(pool, b"null"), "malformed_token")

  return {
    "about": "Locally signed test tokens. None of them is a real Cognito token.",
    "now": NOW,
    "region": pool.region,
    "user_pool_id": pool.user_pool_id,
    "client_id": pool.client_id,
    "jwks": pool.jwks(),
    "cases": cases,
  }


if __name__ == "__main__":
  with open(sys.argv[1], "w", encoding="utf-8") as out:
    json.dump(build(), out, indent=1)
