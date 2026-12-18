"""Who a request is from, by its Amazon Cognito user-pool token.

`CognitoVerifier.verify` checks what AWS prescribes for a user-pool JWT: the RS256 signature
against the pool's published keys, expiry, issuer, `token_use`, and the app client (`aud` on an
ID token, `client_id` on an access token). Everything it refuses is a `CognitoAuthError` with an
HTTP status and a stable code; the same codes come out of the Go package for the same token.

A local check cannot see revocation: a token stays acceptable until it expires.
"""

import json
import re
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

import jwt

__all__ = [
  "Claims",
  "CognitoAuthError",
  "CognitoConfig",
  "CognitoVerifier",
  "TokenUse",
  "bearer_token",
]

TokenUse = Literal["id", "access"]
Fetch = Callable[[str], Mapping[str, Any]]

POOL_ID = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d+_[0-9A-Za-z]+")
TOKEN_SHAPE = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
# A key set is fetched again for an unknown key id at most this often, so a stream of tokens
# with made-up key ids cannot turn each request into a call to Cognito.
REFETCH_COOLDOWN_SECONDS = 60.0
# Keys are re-read this often so one Cognito has retired stops being trusted.
MAX_KEY_AGE_SECONDS = 3600.0
MIN_RSA_BITS = 2048


class CognitoAuthError(Exception):
  """A request refused before any protected work. `status` is 401, or 503 when the pool's keys
  cannot be fetched; `code` is stable and shared with the Go package."""

  def __init__(self, status: int, code: str, message: str):
    super().__init__(message)
    self.status = status
    self.code = code
    self.message = message

  @property
  def headers(self) -> dict[str, str]:
    return {"WWW-Authenticate": "Bearer"} if self.status == 401 else {}

  def body(self) -> dict[str, dict[str, str]]:
    return {"error": {"code": self.code, "message": self.message}}


def _refuse(code: str, message: str) -> CognitoAuthError:
  return CognitoAuthError(401, code, message)


def bearer_token(authorization: str | None) -> str:
  """The token of an `Authorization: Bearer <token>` header. Anything else is `missing_token`."""
  scheme, _, token = (authorization or "").strip().partition(" ")
  token = token.strip()
  if scheme.lower() != "bearer" or not token or " " in token:
    raise _refuse("missing_token", "Send Authorization: Bearer with a Cognito token.")
  return token


@dataclass(frozen=True)
class CognitoConfig:
  """The pool and app clients whose tokens an API accepts, and which of the two tokens.

  `token_use` has no default on purpose: an API takes ID tokens or access tokens, and accepting
  the other kind by accident is the mistake this check exists to stop."""

  region: str
  user_pool_id: str
  client_ids: Sequence[str]
  token_use: TokenUse
  leeway_seconds: float = 0.0
  # Where the pool's keys are read from. Only for tests and proxies; derived from the pool.
  jwks_url: str = ""

  def __post_init__(self) -> None:
    if isinstance(self.client_ids, str):
      raise TypeError("client_ids must be a sequence of app client ids, not one string.")
    object.__setattr__(self, "client_ids", tuple(self.client_ids))
    if not self.region or not POOL_ID.fullmatch(self.user_pool_id or ""):
      raise ValueError("region and user_pool_id (such as us-east-1_AbCdEfGhI) are required.")
    if not self.user_pool_id.startswith(f"{self.region}_"):
      raise ValueError(f"user_pool_id {self.user_pool_id} is not a pool of region {self.region}.")
    if not self.client_ids or not all(isinstance(c, str) and c for c in self.client_ids):
      raise ValueError("client_ids must name at least one app client.")
    if self.token_use not in ("id", "access"):
      raise ValueError("token_use must be 'id' or 'access'.")
    if not 0 <= self.leeway_seconds <= 300:
      raise ValueError("leeway_seconds must be 0 to 300.")

  @property
  def issuer(self) -> str:
    return f"https://cognito-idp.{self.region}.amazonaws.com/{self.user_pool_id}"

  @property
  def keys_url(self) -> str:
    return self.jwks_url or f"{self.issuer}/.well-known/jwks.json"


@dataclass(frozen=True)
class Claims:
  """A verified token. `sub` is the stable user id to key on."""

  sub: str
  token_use: TokenUse
  client_id: str
  username: str = ""
  email: str = ""
  email_verified: bool = False
  groups: tuple[str, ...] = ()
  scopes: tuple[str, ...] = ()
  raw: Mapping[str, Any] = field(default_factory=dict, repr=False)


def _fetch_json(url: str) -> Mapping[str, Any]:
  with urllib.request.urlopen(url, timeout=5) as response:
    return json.loads(response.read().decode("utf-8"))


class _KeySet:
  """The pool's signing keys by key id: fetched on first use, again for a key id not seen yet
  (Cognito rotated) and when they have aged, and kept through a failed fetch."""

  def __init__(self, url: str, fetch: Fetch, monotonic: Callable[[], float]):
    self.url = url
    self.fetch = fetch
    self.monotonic = monotonic
    self.keys: dict[str, Any] = {}
    self.fetched_at: float | None = None
    self.attempted_at: float | None = None
    self.failed = False
    self.lock = threading.Lock()

  def key(self, kid: str) -> Any:
    now = self.monotonic()
    aged = self.fetched_at is None or now - self.fetched_at >= MAX_KEY_AGE_SECONDS
    if kid not in self.keys or aged:
      with self.lock:
        self._refresh(kid)
    if kid in self.keys:
      return self.keys[kid]
    if self.failed:
      raise CognitoAuthError(
        503, "auth_unavailable", "Cannot fetch the sign-in service's keys. Try again in a minute."
      )
    raise _refuse("unknown_key", "The token is not signed by a key of this user pool.")

  def _refresh(self, kid: str) -> None:
    now = self.monotonic()
    aged = self.fetched_at is None or now - self.fetched_at >= MAX_KEY_AGE_SECONDS
    cooling = self.attempted_at is not None and now - self.attempted_at < REFETCH_COOLDOWN_SECONDS
    if cooling or (kid in self.keys and not aged):
      return
    self.attempted_at = now
    try:
      keys = _read_keys(self.fetch(self.url))
    except Exception:  # noqa: BLE001 - any failure to fetch or read means "cannot tell"
      self.failed = True
      return
    self.keys = keys
    self.fetched_at = now
    self.failed = False


def _read_keys(document: Mapping[str, Any]) -> dict[str, Any]:
  keys: dict[str, Any] = {}
  for jwk in document.get("keys", []):
    if not _usable(jwk):
      continue
    try:
      key = jwt.PyJWK(dict(jwk), algorithm="RS256").key
    except jwt.PyJWTError:
      continue
    if key.key_size >= MIN_RSA_BITS:
      keys[jwk["kid"]] = key
  # A reply with no usable key is a broken reply (a captive portal, an outage page), not a pool
  # that stopped signing: the keys already held are worth more than it.
  if not keys:
    raise ValueError("no usable signing key")
  return keys


def _usable(jwk: Mapping[str, Any]) -> bool:
  return (
    isinstance(jwk.get("kid"), str)
    and jwk.get("kty") == "RSA"
    and jwk.get("use", "sig") == "sig"
    and jwk.get("alg", "RS256") == "RS256"
  )


class CognitoVerifier:
  """Verifies tokens of one pool. Build one when the service starts and share it: it caches the
  pool's keys and is safe to use from many threads."""

  def __init__(
    self,
    config: CognitoConfig,
    *,
    fetch: Fetch = _fetch_json,
    clock: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
  ):
    self.config = config
    self.clock = clock
    self._keys = _KeySet(config.keys_url, fetch, monotonic)

  def verify_header(self, authorization: str | None) -> Claims:
    """The claims of the bearer token in an `Authorization` header."""
    return self.verify(bearer_token(authorization))

  def verify(self, token: str) -> Claims:
    """The claims of `token`, or a `CognitoAuthError` saying why it is refused."""
    # The library's base64 reader skips characters it does not know, which would let a token
    # be re-spelled a thousand ways. Three clean base64url parts, or nothing.
    if not TOKEN_SHAPE.fullmatch(token):
      raise _refuse("malformed_token", "The bearer token is not a readable JWT.")
    try:
      header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
      raise _refuse("malformed_token", "The bearer token is not a readable JWT.") from None
    if header.get("alg") != "RS256":
      raise _refuse("unsupported_algorithm", "The token is not signed with RS256.")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
      raise _refuse("malformed_token", "The token names no signing key.")
    key = self._keys.key(kid)

    try:
      # The library proves the signature and nothing else. The claims are judged below, in one
      # fixed order, so this package and the Go one refuse the same token for the same reason.
      payload = jwt.PyJWS().decode(token, key, algorithms=["RS256"])
      claims = json.loads(payload)
    except jwt.InvalidSignatureError:
      raise _refuse("invalid_signature", "The token's signature does not match.") from None
    except (jwt.PyJWTError, ValueError):
      raise _refuse("malformed_token", "The bearer token is not a readable JWT.") from None
    if not isinstance(claims, dict):
      raise _refuse("malformed_token", "The bearer token is not a readable JWT.")
    return self._judge(claims)

  def _judge(self, claims: Mapping[str, Any]) -> Claims:
    config = self.config
    now = self.clock()
    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int | float):
      raise _refuse("missing_claim", "The token has no expiry.")
    if now > exp + config.leeway_seconds:
      raise _refuse("token_expired", "The token has expired.")
    nbf = claims.get("nbf")
    if (
      isinstance(nbf, int | float)
      and not isinstance(nbf, bool)
      and now + config.leeway_seconds < nbf
    ):
      raise _refuse("token_not_yet_valid", "The token is not valid yet.")
    if claims.get("iss") != config.issuer:
      raise _refuse("invalid_issuer", "The token was not issued by this user pool.")
    use = claims.get("token_use")
    if use != config.token_use:
      raise _refuse(
        "invalid_token_use",
        f"This API takes the {config.token_use} token, not the {use if use in ('id', 'access') else 'given'} one.",
      )
    # An ID token names its app client in `aud`, an access token in `client_id`.
    client = claims.get("aud" if use == "id" else "client_id")
    if not isinstance(client, str) or client not in config.client_ids:
      raise _refuse("invalid_audience", "The token was issued to another app client.")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
      raise _refuse("missing_claim", "The token names no user.")

    groups = claims.get("cognito:groups")
    scope = claims.get("scope")
    return Claims(
      sub=sub,
      token_use=config.token_use,
      client_id=client,
      username=str(claims.get("cognito:username") or claims.get("username") or ""),
      email=claims["email"] if isinstance(claims.get("email"), str) else "",
      email_verified=claims.get("email_verified") is True,
      groups=tuple(g for g in groups if isinstance(g, str)) if isinstance(groups, list) else (),
      scopes=tuple(scope.split()) if isinstance(scope, str) else (),
      raw=dict(claims),
    )
