"""FastAPI glue: a dependency that yields the verified claims of the request's bearer token.

verifier = CognitoVerifier(CognitoConfig(...))
current_user = cognito_claims(verifier)

@app.get("/me")
def me(claims: Claims = Depends(current_user)): ...
"""

from collections.abc import Callable

from fastapi import Header, HTTPException

from . import Claims, CognitoAuthError, CognitoVerifier

__all__ = ["cognito_claims"]


def cognito_claims(verifier: CognitoVerifier) -> Callable[..., Claims]:
  """A dependency for `Depends`. It is a plain function, not a coroutine, so FastAPI runs it in
  its thread pool and the rare fetch of the pool's keys never blocks the event loop."""

  def dependency(authorization: str | None = Header(default=None)) -> Claims:
    try:
      return verifier.verify_header(authorization)
    except CognitoAuthError as error:
      raise HTTPException(
        error.status, detail=error.body()["error"], headers=error.headers
      ) from None

  return dependency
