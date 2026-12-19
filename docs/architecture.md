# Architecture

## One repository, four packages

```
packages/web   aws-cognito-kit       npm   browser: core, cognito adapter, react, ui, testing
packages/cdk   aws-cognito-kit-cdk   npm   CognitoAuth construct, aws-cognito-kit-config CLI
go/cognitojwt  (root go.mod)         Go    token verifier, net/http middleware, test pool
python/        aws-cognito-kit       PyPI  token verifier, FastAPI dependency, test pool
```

One repository and one version, because the four are one contract seen from four sides: the
construct creates the pool, its output names it, the browser signs in against it, and the servers
verify what the browser sends. A change to that contract lands in one commit.

Choices that could have gone the other way:

- **Two npm packages, not one and not five.** The browser code and the CDK code share no
  dependency and no user, so they are separate. Inside the browser package the layers are
  subpath exports (`.`, `/cognito`, `/react`, `/ui`, `/testing`) rather than packages: they
  version together, and a bundler drops the ones an app does not import. React is an optional
  peer, so a non-React app installs none of it.
- **`go.mod` at the repository root**, with the package under `go/`. A module in a subdirectory
  needs prefixed tags (`go/v0.1.0`); at the root, the one tag `v0.1.0` versions all four packages.
  The cost is that a Go consumer downloads the other languages' source files in the module zip.
- **A Go library at all.** The Go verifier could have stayed a fix inside its one known consumer.
  It is a package because the rules it enforces (which token, which client) are exactly the ones
  that were missing there, and the cheapest way to keep two verifiers honest is to test them
  against the same tokens: `scripts/cross-check` builds 59 tokens in Python and requires the Go
  package to reach the same verdict, with the same code, for each. That check found three
  disagreements while this was written (docs/testing.md).
- **Go uses the standard library only.** Cognito signs with RS256 and nothing else, so the
  verifier implements RS256 and nothing else, in a dozen lines of `crypto/rsa`. The algorithm a
  token names can never select how it is verified, and there is no dependency to audit. Python
  has no RSA in its standard library, so it uses PyJWT for the signature alone and judges the
  claims itself, in the same order as Go.
- **No Node verifier.** AWS maintains `aws-jwt-verify`; wrapping it would add a dependency and
  no behaviour.

## The browser session

```
your components ── react (provider, guard, hooks) ── core (AuthClient) ── AuthBackend
                                                                              │
                                              cognito adapter (amazon-cognito-identity-js 10)
                                              or the in-memory backend (aws-cognito-kit/testing)
```

`core` knows nothing about Cognito's client library: it talks to the `AuthBackend` port, eight
methods. That is what makes the session rules testable without a network, and what would let
another client library be swapped in.

The rules `core` owns:

- **Three answers, not two.** A check is `authenticated`, `anonymous` or `unavailable`. Only
  Cognito saying the user or refresh token is gone (`isSessionEnded`) is `anonymous`; an unknown
  error is `unavailable`, and a held session survives it.
- **Single-flight.** Concurrent callers share one check, so one refresh.
- **Identity changes win.** A check that was in flight across a sign-in or sign-out is discarded
  and re-run, so a slow refresh cannot resurrect a signed-out user.
- **Sign-out is immediate**; revoking the refresh token with Cognito continues in the background.
- **A refresh timer** fires once, shortly before expiry, so an open page keeps a valid token. It
  is never re-armed on failure. Waking, focus and reconnecting trigger a check (`refreshOnWake`).
- **A wrong device clock cannot lock anyone out.** Tokens the backend calls valid are trusted for
  30 seconds even if the local clock says they expired.

`RequireAuth` waits, rather than redirect, while a check runs, and keeps children it has already
shown mounted through a refresh, so a refresh never discards the state of the page in use.

## Config flows one way

```
CognitoAuth (CDK) ──► stack output "AuthConfig…" (JSON: ids, issuer, JWKS address, password policy)
                              │  aws-cognito-kit-config
        ┌─────────────────────┼─────────────────────────┐
   app env file          Go service env           Python service env
```

Nobody copies a pool id by hand, and the password rules the forms check are the pool's own.

## What stays out

SES identities and DNS, authorization, any app's branding or routes, and every flow listed under
"Scope" in the README.
