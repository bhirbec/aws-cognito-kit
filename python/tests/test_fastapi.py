"""The FastAPI dependency, through a real FastAPI app and a local pool."""

import time

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from aws_cognito_kit import Claims, CognitoVerifier
from aws_cognito_kit.fastapi import cognito_claims
from aws_cognito_kit.testing import FakeUserPool


def client_for(pool: FakeUserPool) -> TestClient:
  verifier = CognitoVerifier(pool.config("id"), fetch=pool.fetch)
  current_user = cognito_claims(verifier)
  app = FastAPI()

  @app.get("/me")
  def me(claims: Claims = Depends(current_user)) -> dict[str, str]:  # noqa: B008 - FastAPI's idiom
    return {"sub": claims.sub, "email": claims.email}

  return TestClient(app)


def test_a_valid_bearer_token_reaches_the_route_with_its_claims():
  pool = FakeUserPool()
  response = client_for(pool).get(
    "/me", headers={"Authorization": f"Bearer {pool.token('id', sub='ada')}"}
  )
  assert response.status_code == 200
  assert response.json() == {"sub": "ada", "email": "ada@example.com"}


def test_refusals_carry_the_status_the_code_and_the_challenge_header():
  pool = FakeUserPool()
  client = client_for(pool)

  missing = client.get("/me")
  assert missing.status_code == 401
  assert missing.headers["www-authenticate"] == "Bearer"
  assert missing.json()["detail"]["code"] == "missing_token"

  wrong_kind = client.get("/me", headers={"Authorization": f"Bearer {pool.token('access')}"})
  assert (wrong_kind.status_code, wrong_kind.json()["detail"]["code"]) == (401, "invalid_token_use")

  expired = pool.token("id", now=time.time() - 7200)
  late = client.get("/me", headers={"Authorization": f"Bearer {expired}"})
  assert (late.status_code, late.json()["detail"]["code"]) == (401, "token_expired")


def test_an_outage_of_the_key_endpoint_is_503_not_401():
  pool = FakeUserPool()
  pool.offline = True
  response = client_for(pool).get("/me", headers={"Authorization": f"Bearer {pool.token('id')}"})
  assert response.status_code == 503
  assert response.json()["detail"]["code"] == "auth_unavailable"
  assert "www-authenticate" not in response.headers
