# What is tested, and what is not

No test in this repository talks to AWS. Every token is signed with a key generated in the test,
and every "Cognito" is one of three stand-ins, named here so none is mistaken for the real thing.

| Stand-in | What it replaces | Used by |
|---|---|---|
| The in-memory backend (`aws-cognito-kit/testing`) | The whole sign-in service, behind the `AuthBackend` port | core, React and form tests; the demo page |
| A stubbed `fetch` (`packages/web/tests/cognito/stub.ts`) | Cognito's HTTP API, under the real client library | the adapter tests |
| A stubbed hosted domain (`packages/web/tests/cognito/hosted-stub.ts`) | The pool domain's `/oauth2/token` and `/oauth2/revoke`, under the real oidc-client-ts; it checks the PKCE verifier and signs nothing | the Google sign-in tests |
| Stand-in `ListUsers`, `AdminLinkProviderForUser`, `AdminGetUser` and DynamoDB (`packages/cdk/tests/sign-up-check.test.ts`, `link-intent.test.ts`) | Cognito and the permit table, for the PreSignUp trigger and the link handler | their tests |
| A local pool (`FakeUserPool`, `cognitotest.Pool`) | The pool's signing key and its published key set | the Go and Python verifier tests |

## Suites

| Suite | Runs | Covers |
|---|---|---|
| `packages/web/tests/core` | vitest, node | single-flight; the three-way result; transient failure against real sign-out, per error code; checks in flight across sign-in, sign-out and a redirect's completion; one account per email on the in-memory backend; cross-tab events; the refresh timer; a wrong device clock; password rules against Cognito's character list |
| `packages/web/tests/cognito` | vitest, real client library, stubbed HTTP | storage keys; a version 6 session picked up with no request; one refresh for concurrent callers; network down and 5xx leave storage untouched; a rejected refresh token clears it; SRP never sends the password; sign-out revokes; sign-up, confirmation, recovery; Google: the authorize request (S256, state, nonce, provider), a callback replayed, forged or from another tab, a wrong verifier, tokens of another client, pool or nonce, cancellation and trigger refusals, refresh keeping the refresh token, `invalid_grant`, an outage, sign-out through `/logout`, other tabs |
| `packages/web/tests/react` | vitest, jsdom | provider mount, re-check, wake listeners, unmount, StrictMode; the guard waiting, keeping a mounted page through a refresh, and unmounting on a real sign-out; hook states, double submit, unmount mid-flight |
| `packages/web/tests/ui` | vitest, jsdom, axe | each form's validation, errors, success, busy state, keyboard order; ARIA wiring; every slot, label and state attribute; "Continue with Google": shown only with a provider, busy, a page restored from the back-forward cache |
| `packages/web/tests/styles.test.ts` | vitest | the stylesheet's selectors: scoped, low specificity, no `!important`, the documented variables |
| `examples/web/tests` | Playwright, headless Chromium | two themes by two colour schemes through axe with contrast; layout at 320px; focus rings; palette inheritance; isolation in both directions |
| `packages/cdk/tests` | vitest, CDK assertions | retention and deletion protection; the client's flows; caller-owned SES and no SES, DNS or IAM resource; the trigger's runtime, role and permission; pinned logical IDs; no secret in the template; the trigger's code; the config CLI; `hostedSignIn`: unchanged template without it, same pool and client IDs with it, code grant only, Google's secret as a reference (a literal refused), the domain, the PreSignUp trigger's code and its one permission |
| `go/cognitojwt`, `python/tests` | `go test -race`, pytest | every refusal, key rotation, the refetch cooldown, outages with and without held keys, broken key documents, weak keys, concurrency, the header parser, config validation, the middleware and the FastAPI dependency |
| `scripts/cross-check` | both | 59 tokens for which Go and Python must reach the same verdict |

## How the tests were tested

The race, guard and verifier tests were run against deliberately broken code (the identity check
removed, single-flight removed, `token_use` unchecked, the signature unchecked, and so on) to see
them fail. That found tests that passed for the wrong reason, since rewritten: a "stale check"
that was not stale, a guard test in which React never re-rendered the guard, and one that the
provider's own mount check was satisfying.

The cross-check found three real disagreements between the two verifiers, all fixed: an unsigned
token was "malformed" in Go and "unsupported algorithm" in Python; the Go JWT library then in use
read the payload before proving the signature; and Go's base64 reader accepted a valid token with
a line break appended.

The browser suite found that a page styling bare elements could restyle parts of the forms, and
that a footer link out-ranked the app's own link style.

## Not proven here

- **Real Cognito.** Nothing here signs in to a pool, receives an email, or verifies a token
  Cognito signed. That takes a pool and a user, in the application that owns them. The first
  consumer's repository runs its end-to-end suite against its own pool.
- **Real SRP.** The adapter tests show the password is not sent; the proof is never completed,
  because the stub cannot check it.
- **Email content as delivered.** The trigger's output is tested as a function, not through SES.
- **CloudFormation's behaviour.** Synth assertions show what the template says, not what an
  update does. docs/adopting-an-existing-pool.md gives the checks that do.
- **Browsers other than Chromium**, and screen readers themselves: axe and ARIA assertions stand
  in for them.
- **Google, for real**: its consent screen, the error Cognito actually sends back for a
  cancellation, the trigger inside a real sign-up, and the domain's `/logout` cookie
  (docs/federated-sign-in.md).
- **The flows out of scope** (README): MFA, passkeys, forced new password, managed login.
