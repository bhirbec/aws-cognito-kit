"""The shared verdicts, checked by the Python verifier. The Go verifier checks the same list in
go/cognitojwt/vectors_test.go when `scripts/cross-check` gives it the file."""

import pytest

from aws_cognito_kit import CognitoAuthError, CognitoConfig, CognitoVerifier

from .vectors import build

VECTORS = build()


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_shared_verdict(case):
  config = CognitoConfig(
    VECTORS["region"], VECTORS["user_pool_id"], (VECTORS["client_id"],), case["token_use"]
  )
  verifier = CognitoVerifier(
    config, fetch=lambda url: VECTORS["jwks"], clock=lambda: VECTORS["now"]
  )
  try:
    verifier.verify(case["token"])
    verdict = "ok"
  except CognitoAuthError as error:
    assert error.status == 401
    verdict = error.code
  assert verdict == case["expect"]


def test_the_list_covers_every_refusal_a_token_can_earn():
  assert {c["expect"] for c in VECTORS["cases"]} == {
    "ok",
    "malformed_token",
    "unsupported_algorithm",
    "unknown_key",
    "invalid_signature",
    "missing_claim",
    "token_expired",
    "token_not_yet_valid",
    "invalid_issuer",
    "invalid_token_use",
    "invalid_audience",
  }
