"""The verifier against a local pool: tokens signed with a local RSA key, the key set served by
a function. No network, no AWS, and not evidence about a real pool's tokens."""

import threading
from collections.abc import Iterator
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from aws_cognito_kit import (
  MAX_KEY_AGE_SECONDS,
  REFETCH_COOLDOWN_SECONDS,
  CognitoAuthError,
  CognitoConfig,
  CognitoVerifier,
  TokenUse,
  bearer_token,
)
from aws_cognito_kit.testing import FakeUserPool

NOW = 1_800_000_000.0


class Clock:
  def __init__(self):
    self.wall = NOW
    self.mono = 1000.0

  def advance(self, seconds: float) -> None:
    self.wall += seconds
    self.mono += seconds


@pytest.fixture(scope="module")
def pool() -> FakeUserPool:
  return FakeUserPool()


@pytest.fixture
def clock() -> Clock:
  return Clock()


def make(pool: FakeUserPool, clock: Clock, use: TokenUse = "id", **config) -> CognitoVerifier:
  pool.offline = False
  return CognitoVerifier(
    pool.config(use, **config),
    fetch=pool.fetch,
    clock=lambda: clock.wall,
    monotonic=lambda: clock.mono,
  )


def refused(verifier: CognitoVerifier, token: str) -> tuple[int, str]:
  with pytest.raises(CognitoAuthError) as caught:
    verifier.verify(token)
  return caught.value.status, caught.value.code


# ---- what is accepted ----


def test_id_token_is_verified_and_its_claims_returned(pool, clock):
  claims = make(pool, clock).verify(
    pool.token("id", sub="ada", now=NOW, **{"cognito:groups": ["admins", "beta"]})
  )
  assert (claims.sub, claims.token_use, claims.client_id) == ("ada", "id", "exampleclientid")
  assert (claims.username, claims.email, claims.email_verified) == ("ada", "ada@example.com", True)
  assert claims.groups == ("admins", "beta")
  assert claims.raw["iss"] == pool.issuer


def test_access_token_is_verified_against_client_id_not_aud(pool, clock):
  token = pool.token("access", sub="ada", now=NOW)
  assert "aud" not in jwt.decode(token, options={"verify_signature": False})
  claims = make(pool, clock, use="access").verify(token)
  assert (claims.sub, claims.token_use, claims.client_id, claims.username) == (
    "ada",
    "access",
    "exampleclientid",
    "ada",
  )
  assert claims.scopes == ("aws.cognito.signin.user.admin",)
  assert claims.email == ""


def test_any_of_the_configured_app_clients_is_accepted(pool, clock):
  verifier = make(pool, clock, client_ids=["web-client", "mobile-client"])
  assert (
    verifier.verify(pool.token("id", now=NOW, aud="mobile-client")).client_id == "mobile-client"
  )
  assert refused(verifier, pool.token("id", now=NOW)) == (401, "invalid_audience")


# ---- what is refused, and why ----


def test_token_use_the_other_token_of_the_same_user_is_refused(pool, clock):
  assert refused(make(pool, clock, use="id"), pool.token("access", now=NOW)) == (
    401,
    "invalid_token_use",
  )
  assert refused(make(pool, clock, use="access"), pool.token("id", now=NOW)) == (
    401,
    "invalid_token_use",
  )
  assert refused(make(pool, clock), pool.token("id", now=NOW, token_use=None)) == (
    401,
    "invalid_token_use",
  )
  assert refused(make(pool, clock), pool.token("id", now=NOW, token_use="refresh")) == (
    401,
    "invalid_token_use",
  )


def test_a_token_for_another_app_client_of_the_same_pool_is_refused(pool, clock):
  assert refused(make(pool, clock), pool.token("id", now=NOW, aud="another-client")) == (
    401,
    "invalid_audience",
  )
  assert refused(
    make(pool, clock, use="access"), pool.token("access", now=NOW, client_id="another-client")
  ) == (401, "invalid_audience")
  # An access token is judged by client_id alone: a matching aud does not rescue it, and vice versa.
  assert refused(
    make(pool, clock, use="access"),
    pool.token("access", now=NOW, client_id=None, aud="exampleclientid"),
  ) == (401, "invalid_audience")
  assert refused(
    make(pool, clock), pool.token("id", now=NOW, aud=None, client_id="exampleclientid")
  ) == (401, "invalid_audience")
  assert refused(make(pool, clock), pool.token("id", now=NOW, aud=["exampleclientid"])) == (
    401,
    "invalid_audience",
  )


def test_a_token_of_another_pool_or_issuer_is_refused(pool, clock):
  verifier = make(pool, clock)
  for issuer in [
    "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_OTHER",
    "https://cognito-idp.eu-west-1.amazonaws.com/us-east-1_EXAMPLE",
    "https://evil.example.com/us-east-1_EXAMPLE",
    pool.issuer + "/",
    None,
  ]:
    assert refused(verifier, pool.token("id", now=NOW, iss=issuer)) == (401, "invalid_issuer"), (
      issuer
    )


def test_expiry_is_judged_on_the_servers_clock_with_the_configured_leeway(pool, clock):
  token = pool.token("id", now=NOW)  # expires at NOW + 3600
  verifier = make(pool, clock)
  clock.advance(3600)
  assert verifier.verify(token).sub == "user-1"  # at the very second of expiry
  clock.advance(1)
  assert refused(verifier, token) == (401, "token_expired")

  lenient = make(pool, clock, leeway_seconds=30)
  assert lenient.verify(token).sub == "user-1"
  clock.advance(30)
  assert refused(lenient, token) == (401, "token_expired")


def test_missing_or_nonsense_claims_are_refused(pool, clock):
  verifier = make(pool, clock)
  assert refused(verifier, pool.token("id", now=NOW, exp=None)) == (401, "missing_claim")
  assert refused(verifier, pool.token("id", now=NOW, exp="tomorrow")) == (401, "missing_claim")
  assert refused(verifier, pool.token("id", now=NOW, sub=None)) == (401, "missing_claim")
  assert refused(verifier, pool.token("id", now=NOW, nbf=NOW + 600)) == (401, "token_not_yet_valid")
  assert verifier.verify(pool.token("id", now=NOW, nbf=NOW - 1)).sub == "user-1"


def test_signature_a_tampered_or_foreign_token_is_refused(pool, clock):
  verifier = make(pool, clock)
  header, payload, signature = pool.token("id", now=NOW).split(".")
  forged_payload = pool.token("id", sub="admin", now=NOW).split(".")[1]
  assert refused(verifier, f"{header}.{forged_payload}.{signature}") == (401, "invalid_signature")
  assert refused(verifier, f"{header}.{payload}.{signature[:-4]}AAAA") == (401, "invalid_signature")

  # Signed by someone else's key, claiming this pool's key id.
  stranger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
  forged = jwt.encode(
    pool.claims("id", now=NOW), stranger, algorithm="RS256", headers={"kid": pool.kid}
  )
  assert refused(verifier, forged) == (401, "invalid_signature")


def test_algorithm_only_rs256_is_accepted(pool, clock):
  verifier = make(pool, clock)
  claims = pool.claims("id", now=NOW)
  unsigned = jwt.encode(claims, None, algorithm="none", headers={"kid": pool.kid})  # pyright: ignore[reportArgumentType]
  assert refused(verifier, unsigned) == (401, "unsupported_algorithm")
  # The classic confusion: an HMAC token keyed with the public key's text.
  hmac = jwt.encode(
    claims, "the-public-key-as-a-shared-secret-000", algorithm="HS256", headers={"kid": pool.kid}
  )
  assert refused(verifier, hmac) == (401, "unsupported_algorithm")
  assert pool.fetches == 0 or verifier._keys.fetched_at is None  # refused before any key was needed


@pytest.mark.parametrize(
  "token", ["", "abc", "a.b", "a.b.c", "....", "eyJhbGciOiJSUzI1NiJ9.e30.sig"]
)
def test_malformed_tokens_are_refused(pool, clock, token):
  status, code = refused(make(pool, clock), token)
  assert (status, code) == (401, "malformed_token")


def test_a_token_naming_no_key_is_malformed(pool, clock):
  token = jwt.encode(pool.claims("id", now=NOW), pool._keys[pool.kid], algorithm="RS256")
  assert refused(make(pool, clock), token) == (401, "malformed_token")


# ---- the pool's keys ----


def test_keys_are_fetched_once_and_cached(pool, clock):
  verifier = make(pool, clock)
  before = pool.fetches
  for _ in range(5):
    verifier.verify(pool.token("id", now=NOW))
  assert pool.fetches == before + 1


def test_rotation_a_new_key_id_triggers_one_refetch(clock):
  pool = FakeUserPool()
  verifier = make(pool, clock)
  old = pool.token("id", now=NOW)
  verifier.verify(old)
  clock.advance(REFETCH_COOLDOWN_SECONDS)

  pool.rotate()
  assert verifier.verify(pool.token("id", now=NOW + 60)).sub == "user-1"
  assert pool.fetches == 2
  assert verifier.verify(old).sub == "user-1"  # the previous key is still published
  assert pool.fetches == 2


def test_rotation_a_retired_key_stops_being_trusted_once_the_keys_age(clock):
  pool = FakeUserPool()
  verifier = make(pool, clock)
  old = pool.token("id", now=NOW + MAX_KEY_AGE_SECONDS)
  verifier.verify(old)
  pool.rotate(keep_previous=False)
  assert verifier.verify(old).sub == "user-1"  # still cached
  clock.advance(MAX_KEY_AGE_SECONDS)
  assert refused(verifier, old) == (401, "unknown_key")


def test_unknown_key_ids_cannot_make_every_request_call_cognito(clock):
  pool = FakeUserPool()
  verifier = make(pool, clock)
  verifier.verify(pool.token("id", now=NOW))
  bogus = pool.token("id", now=NOW, kid="made-up")
  for _ in range(20):
    assert refused(verifier, bogus) == (401, "unknown_key")
  assert pool.fetches == 1
  clock.advance(REFETCH_COOLDOWN_SECONDS)
  assert refused(verifier, bogus) == (401, "unknown_key")
  assert pool.fetches == 2


def test_network_down_with_no_keys_is_unavailable_not_unauthorized(clock):
  pool = FakeUserPool()
  verifier = make(pool, clock)
  pool.offline = True
  token = pool.token("id", now=NOW)
  with pytest.raises(CognitoAuthError) as caught:
    verifier.verify(token)
  assert (caught.value.status, caught.value.code) == (503, "auth_unavailable")
  assert caught.value.headers == {}
  assert refused(verifier, token) == (503, "auth_unavailable")
  assert pool.fetches == 1  # not retried on every request

  pool.offline = False
  clock.advance(REFETCH_COOLDOWN_SECONDS)
  assert verifier.verify(token).sub == "user-1"


def test_network_down_keeps_serving_the_keys_already_held(clock):
  pool = FakeUserPool()
  verifier = make(pool, clock)
  token = pool.token("id", now=NOW + 2 * MAX_KEY_AGE_SECONDS)
  verifier.verify(token)
  pool.offline = True
  clock.advance(MAX_KEY_AGE_SECONDS + 1)
  assert verifier.verify(token).sub == "user-1"  # stale keys beat an outage
  # A key that cannot be checked during the outage is "cannot tell", not "forged".
  assert refused(verifier, pool.token("id", now=NOW, kid="rotated-while-down")) == (
    503,
    "auth_unavailable",
  )


def test_a_broken_key_document_does_not_replace_good_keys(clock):
  pool = FakeUserPool()
  replies: Iterator[Any] = iter(
    [pool.jwks(), {}, {"keys": [{"kty": "RSA", "kid": "x", "n": "AQAB", "e": "AQAB"}]}, "<html>"]
  )
  verifier = CognitoVerifier(
    pool.config("id"),
    fetch=lambda url: next(replies),
    clock=lambda: clock.wall,
    monotonic=lambda: clock.mono,
  )
  token = pool.token("id", now=NOW + 10 * MAX_KEY_AGE_SECONDS)
  verifier.verify(token)
  for _ in range(3):
    clock.advance(MAX_KEY_AGE_SECONDS)
    assert verifier.verify(token).sub == "user-1"


@pytest.mark.filterwarnings("ignore:The RSA key is 1024 bits")
def test_keys_that_are_not_strong_rs256_signing_keys_are_ignored(clock):
  pool = FakeUserPool()
  weak = FakeUserPool()
  weak.rotate(keep_previous=False, bits=1024)
  document = pool.jwks()
  document["keys"] += weak.jwks()["keys"]
  document["keys"].append({**pool.jwks()["keys"][0], "kid": "enc-key", "use": "enc"})
  document["keys"].append({**pool.jwks()["keys"][0], "kid": "other-alg", "alg": "RS512"})
  verifier = CognitoVerifier(
    pool.config("id"),
    fetch=lambda url: document,
    clock=lambda: clock.wall,
    monotonic=lambda: clock.mono,
  )
  assert verifier.verify(pool.token("id", now=NOW)).sub == "user-1"
  assert refused(verifier, weak.token("id", now=NOW)) == (401, "unknown_key")
  assert sorted(verifier._keys.keys) == [pool.kid]


def test_concurrent_first_requests_share_one_fetch(clock):
  pool = FakeUserPool()
  verifier = make(pool, clock)
  token = pool.token("id", now=NOW)
  gate = threading.Barrier(8)
  results: list[str] = []

  def work():
    gate.wait()
    results.append(verifier.verify(token).sub)

  threads = [threading.Thread(target=work) for _ in range(8)]
  for t in threads:
    t.start()
  for t in threads:
    t.join()
  assert results == ["user-1"] * 8
  assert pool.fetches == 1


def test_the_keys_are_read_from_the_pools_own_address(pool, clock):
  seen: list[str] = []

  def fetch(url: str):
    seen.append(url)
    return pool.jwks()

  CognitoVerifier(pool.config("id"), fetch=fetch, clock=lambda: clock.wall).verify(
    pool.token("id", now=NOW)
  )
  assert seen == [
    "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json"
  ]


# ---- the header and the config ----


@pytest.mark.parametrize(
  "header", ["Bearer abc.def.ghi", "bearer abc.def.ghi", "BEARER   abc.def.ghi  "]
)
def test_bearer_token_reads_the_scheme_case_insensitively(header):
  assert bearer_token(header) == "abc.def.ghi"


@pytest.mark.parametrize(
  "header", [None, "", "Bearer", "Bearer ", "abc.def.ghi", "Basic abc", "Bearer a b", "Token abc"]
)
def test_anything_but_a_bearer_token_is_missing_token(header):
  with pytest.raises(CognitoAuthError) as caught:
    bearer_token(header)
  assert (caught.value.status, caught.value.code) == (401, "missing_token")
  assert caught.value.headers == {"WWW-Authenticate": "Bearer"}
  assert caught.value.body() == {
    "error": {"code": "missing_token", "message": caught.value.message}
  }


def test_verify_header_does_both(pool, clock):
  verifier = make(pool, clock)
  assert verifier.verify_header(f"Bearer {pool.token('id', now=NOW)}").sub == "user-1"
  with pytest.raises(CognitoAuthError) as caught:
    verifier.verify_header(pool.token("id", now=NOW))  # a bare token is not a bearer header
  assert caught.value.code == "missing_token"


@pytest.mark.parametrize(
  "overrides, message",
  [
    ({"client_ids": ()}, "at least one app client"),
    ({"client_ids": ("",)}, "at least one app client"),
    ({"client_ids": "exampleclientid"}, "not one string"),
    ({"token_use": "both"}, "'id' or 'access'"),
    ({"token_use": ""}, "'id' or 'access'"),
    ({"user_pool_id": ""}, "required"),
    ({"user_pool_id": "EXAMPLE"}, "required"),
    ({"region": "eu-west-1"}, "not a pool of region"),
    ({"region": ""}, "required"),
    ({"leeway_seconds": 301}, "0 to 300"),
    ({"leeway_seconds": -1}, "0 to 300"),
  ],
)
def test_a_config_that_would_accept_too_much_never_starts(overrides, message):
  values = {
    "region": "us-east-1",
    "user_pool_id": "us-east-1_EXAMPLE",
    "client_ids": ("c",),
    "token_use": "id",
  }
  with pytest.raises((ValueError, TypeError), match=message):
    CognitoConfig(**{**values, **overrides})


def test_config_derives_the_issuer_and_keys_address():
  config = CognitoConfig("eu-west-3", "eu-west-3_AbC123", ["c1", "c2"], "access")
  assert config.client_ids == ("c1", "c2")
  assert config.issuer == "https://cognito-idp.eu-west-3.amazonaws.com/eu-west-3_AbC123"
  assert config.keys_url == config.issuer + "/.well-known/jwks.json"
