# Verifying tokens on a server

The Go and Python packages apply the checks AWS prescribes for a user-pool token
([Verifying a JSON Web Token](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html)),
in this order. The first that fails names the refusal:

| # | Check | Code |
|---|---|---|
| 1 | An `Authorization: Bearer <token>` header (scheme case-insensitive, nothing else) | `missing_token` |
| 2 | Three base64url parts and nothing more: a token has one spelling | `malformed_token` |
| 3 | `alg` is `RS256` | `unsupported_algorithm` |
| 4 | `kid` names a key the pool publishes | `unknown_key` |
| 5 | The signature matches | `invalid_signature` |
| 6 | `exp` is present and not passed (plus `leeway`, default 0) | `missing_claim`, `token_expired` |
| 7 | `nbf`, when present, has come | `token_not_yet_valid` |
| 8 | `iss` is exactly the pool's issuer | `invalid_issuer` |
| 9 | `token_use` is the one the API takes | `invalid_token_use` |
| 10 | The app client is one of yours: `aud` on an ID token, `client_id` on an access token | `invalid_audience` |
| 11 | `sub` is present | `missing_claim` |

All are HTTP 401, with `WWW-Authenticate: Bearer`. One more is 503: `auth_unavailable`, when the
pool's keys cannot be fetched and the key needed is not already held. An outage is not a forgery.

Both packages answer a refused request with `{"error": {"code": "…", "message": "…"}}`.

## Config

`region`, `user_pool_id`, at least one app client id, and `token_use`. There is no default for
`token_use` and no way to skip the client check: an API that takes ID tokens must refuse access
tokens, and both must refuse a token issued to another app client of the same pool. A config
missing either does not start.

Which token? Access tokens are meant for APIs. An ID token works if the API only needs to know
who the caller is, and it carries the email.

## Keys

Fetched on first use from `https://cognito-idp.<region>.amazonaws.com/<pool>/.well-known/jwks.json`
and cached. An unknown `kid` triggers a refetch, at most once a minute, so made-up key ids
cannot turn every request into a call to Cognito. Keys are re-read hourly so a retired key stops
being trusted, and a failed fetch keeps the keys already held. Only RSA signing keys of 2048 bits
or more are loaded.

## What this cannot do

See revocation. A signed-out or deleted user's token is accepted until it expires (an hour by
default). Shorten the token lifetime on the app client if that is too long, or ask Cognito.

## Testing your own handlers

Each package ships a local stand-in for the pool: a test key, the key set it would publish, and
signed tokens with any claims.

```python
from aws_cognito_kit.testing import FakeUserPool
pool = FakeUserPool()
verifier = CognitoVerifier(pool.config("access"), fetch=pool.fetch)
client.get("/me", headers={"Authorization": f"Bearer {pool.token('access', sub='user-1')}"})
```

```go
pool := cognitotest.NewPool(); defer pool.Close()
verifier, _ := cognitojwt.NewVerifier(pool.Config(cognitojwt.TokenUseAccess))
token := pool.Token(cognitojwt.TokenUseAccess, "user-1", time.Now(), nil)
```

These tokens are not Cognito's. They prove your wiring, not AWS.
