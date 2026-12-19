# aws-cognito-kit

Email-and-password sign-in on an Amazon Cognito user pool, for the four places an app needs it:

| Where | What | Entry point |
|---|---|---|
| Browser | A session that stays fresh and never mistakes an outage for a logout, with sign-in, sign-up, confirmation and password recovery | `aws-cognito-kit` (npm), framework-free |
| React | A provider, a guard, headless hooks, and optional themeable forms | `aws-cognito-kit/react`, `aws-cognito-kit/ui` |
| Infrastructure | A CDK construct for the pool, its app client, and a confirmation-link email or your own code emails | `aws-cognito-kit-cdk` (npm) |
| Servers | Token verification with one list of refusal codes | Go `…/go/cognitojwt`, Python `aws_cognito_kit` |

It was extracted from a production app, and it is small on purpose. What it does not do is listed
under [Scope](#scope).

- [docs/architecture.md](docs/architecture.md): how the pieces fit, and why they are split this way
- [docs/styling.md](docs/styling.md): theming the forms
- [docs/verifying-tokens.md](docs/verifying-tokens.md): the server-side rules and error codes
- [docs/federated-sign-in.md](docs/federated-sign-in.md): "Continue with Google", the construct, the browser and Google's console
- [docs/adopting-an-existing-pool.md](docs/adopting-an-existing-pool.md): moving a live pool onto the construct without replacing it
- [docs/testing.md](docs/testing.md): what is tested, with what, and what is not
- [docs/research.md](docs/research.md): the facts this was built on, with sources and dates

## Browser

```ts
import { createCognitoAuthClient } from 'aws-cognito-kit/cognito';

export const auth = createCognitoAuthClient({
  userPoolId: 'us-east-1_EXAMPLE',
  userPoolClientId: 'exampleclientid',
});

const result = await auth.loadSession();   // 'authenticated' | 'anonymous' | 'unavailable', never rejects
await fetch('/api/me', { headers: await auth.authHeader('access') });
```

`unavailable` means "could not tell" (offline, throttled, a 5xx) and never signs anyone out: the
session is dropped only when Cognito itself says the user or the refresh token is gone.
`loadSession` is single-flight, so a tab waking from sleep runs one refresh however many callers
ask.

## React

```tsx
import { AuthProvider, RequireAuth, useAuth, useSignIn } from 'aws-cognito-kit/react';

<AuthProvider client={auth} recheckKey={pathname}>   {/* your router's pathname */}
  <RequireAuth fallback={<Navigate to="/login" />}>
    <Account />
  </RequireAuth>
</AuthProvider>
```

The kit has no router and no component library. `recheckKey` and `fallback` are where yours plug
in. Build forms on the hooks (`useSignIn`, `useSignUp`, `useConfirmSignUp`,
`useResendSignUpCode`, `useResetPassword`, `useConfirmResetPassword`, `useSignOut`,
`useSignInWithRedirect`) with whatever
markup you already have, or use the ready-made ones:

```tsx
import { SignInForm } from 'aws-cognito-kit/ui';
import 'aws-cognito-kit/styles.css';

<SignInForm onSuccess={() => navigate('/')} footer={<Link to="/forgot">Forgot your password?</Link>} />
```

`examples/web` shows all five forms in two themes: `npm run build && npm run dev -w aws-cognito-kit-example-web`.

## Infrastructure

```ts
import { CognitoAuth } from 'aws-cognito-kit-cdk';

const auth = new CognitoAuth(stack, 'Auth', {
  email: { fromEmail: 'noreply@example.com', fromName: 'Example', sesVerifiedDomain: 'example.com' },
  confirmationLinkEmail: {
    confirmUrl: 'https://app.example.com/confirm',
    subject: 'Confirm your Example account',
  },
});
```

- **Retained by default.** The pool and its app client survive `cdk destroy`. A disposable
  environment says so: `removalPolicy: RemovalPolicy.DESTROY`.
- **SES stays yours.** `email` names an identity that already exists. The construct creates no
  identity, no DNS record and requests no production access. Without `email`, Cognito's own
  capped sender is used.
- **Your own code emails.** `codeEmails: { signUp, resendCode, forgotPassword }` gives each email a
  subject and an HTML body in which `{{code}}` stands for the code; a message left out stays
  Cognito's. It needs `email` (Cognito applies custom messages only when SES sends), and it and
  `confirmationLinkEmail` exclude each other: a pool has one CustomMessage trigger.
- **The email trigger can write logs and nothing else**, and runs on Node.js 24.
- **One output for every consumer.** The stack publishes its ids as one JSON output, and
  `npx aws-cognito-kit-config --stack <name> --env VITE_POOL_ID=userPoolId --merge app/.env`
  writes them wherever they are needed.

## Servers

```go
verifier, err := cognitojwt.NewVerifier(cognitojwt.Config{
    Region: "us-east-1", UserPoolID: "us-east-1_EXAMPLE",
    ClientIDs: []string{"exampleclientid"}, TokenUse: cognitojwt.TokenUseAccess,
})
mux.Handle("/api/", verifier.Middleware(api))   // claims: cognitojwt.FromContext(r.Context())
```

```python
verifier = CognitoVerifier(CognitoConfig("us-east-1", "us-east-1_EXAMPLE", ("exampleclientid",), token_use="access"))
claims = verifier.verify_header(request.headers.get("Authorization"))   # raises CognitoAuthError
```

Both check the signature, expiry, issuer, `token_use` and the app client, and refuse a config
that would accept too much. In Node, use AWS's own
[`aws-jwt-verify`](https://github.com/awslabs/aws-jwt-verify): the kit adds nothing to it.

## Scope

Covered: sign-in (SRP), sign-up, confirmation by code or by emailed link, resending the code,
password reset, sign-out with refresh-token revocation, silent refresh, cross-tab sync, and
**sign-in with Google** through the pool's Cognito domain or the app's own (code grant with PKCE,
one account per email, linked to a password account only with proof of both:
[docs/federated-sign-in.md](docs/federated-sign-in.md)). Google's OAuth client
is still made by hand in Google's console.

Not covered, and not hidden: **MFA** (TOTP, SMS, email codes), **passkeys**, a **forced new
password** for admin-created users, **managed login** (the Essentials plan's hosted pages),
providers other than Google, unlinking, changing a
password while signed in, profile editing and account deletion. A sign-in that needs one of these
returns `{ status: 'unsupported', step }` rather than hanging, and the construct's `userPool` and
`client` props pass any Cognito setting through, but the kit has no flow or test for them.

Authorization (who may do what) is the app's: the kit says who someone is.

## Install

Nothing is published to a registry yet. Until it is, pin a commit:

| | |
|---|---|
| Go | `go get github.com/bhirbec/aws-cognito-kit@<commit>`, import `github.com/bhirbec/aws-cognito-kit/go/cognitojwt`. No dependency outside the standard library. |
| Python (uv) | `aws-cognito-kit = { git = "https://github.com/bhirbec/aws-cognito-kit", subdirectory = "python", rev = "<commit>" }` under `[tool.uv.sources]`. With pip: `aws-cognito-kit @ git+https://github.com/bhirbec/aws-cognito-kit@<commit>#subdirectory=python`. |
| npm | npm cannot install from a subdirectory of a git repository, so build the two tarballs at the commit you pin, `scripts/pack <dir>`, and depend on them as files (`"aws-cognito-kit": "file:./vendor/aws-cognito-kit-0.1.0.tgz"`). The script prints each file's SHA-256, and two builds of one commit give the same bytes. |

The four packages share one version, the one in `packages/*/package.json` and
`python/pyproject.toml`. A release is a tag `vX.Y.Z` on `main`, which is also the Go module
version; the npm and Python packages are published from it.

| Runtime | Supported |
|---|---|
| Node.js | 20 and later (build, tests, CDK) |
| Browsers | ES2020 with `fetch`; the stylesheet needs `light-dark()` and `color-mix()` (2024 baseline) |
| React | 18 and 19 |
| aws-cdk-lib | 2.272.0 and later |
| Go | 1.22 and later |
| Python | 3.10 and later |

## Develop

```sh
npm ci                  # the two TypeScript packages and the demo
scripts/check           # everything that needs no browser and no AWS, all four languages
npm run test:browser    # layout, contrast, focus and CSS isolation, in headless Chromium
```

`scripts/check` needs Node, `uv` and Go. No test in this repository talks to AWS, and every
token in it is signed locally. [docs/testing.md](docs/testing.md) says what that leaves unproven.

## Licence

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Not affiliated
with Amazon.
