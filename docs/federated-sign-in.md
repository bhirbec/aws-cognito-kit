# Sign-in with Google

Google as an identity provider of the pool, reached by the OAuth 2.0 authorization code grant with
PKCE on the pool's Cognito domain. The password forms keep working as they were; an app without
`hostedSignIn` and `oauth` gets nothing new, and its template does not change.

## The construct

```ts
import { SecretValue } from 'aws-cdk-lib';

new CognitoAuth(stack, 'Auth', {
  hostedSignIn: {
    domainPrefix: 'example-app-111111111111',              // <prefix>.auth.<region>.amazoncognito.com
    callbackUrls: ['https://app.example.com/auth/callback/'],
    logoutUrls: ['https://app.example.com/'],
    google: {
      clientId: '000000000000-example.apps.googleusercontent.com',
      clientSecret: SecretValue.secretsManager('example/google-oauth', { jsonField: 'client_secret' }),
    },
  },
});
```

Added to a pool already deployed, this updates the pool and its app client in place: their
logical IDs stay, and none of the client properties it sets (OAuth flows, scopes, callback and
sign-out URLs, identity providers) replaces a client. It adds a domain, the Google provider and
a PreSignUp trigger. Check with `cdk diff` that the pool and client say "modified", never
"replace", before deploying (docs/adopting-an-existing-pool.md).

- **The code grant only**, scopes `openid email`, no implicit grant, no client secret on the app
  client. `SupportedIdentityProviders` is Google alone, so the hosted pages never offer a second,
  unbranded password form; password sign-in still goes through the API with SRP.
- **Google's secret never touches the template.** It is a deploy-time reference; a literal is
  refused at synth.
- **Only `email` and `email_verified` are mapped** from Google, with scopes `openid email`. Nothing
  else of the Google profile is copied.
- **The classic hosted UI**, said explicitly: managed login needs the Essentials plan, and the
  construct changes no plan. Everything here works on Lite.
- **The `Config` output gains `oauth.domain`**, which `aws-cognito-kit-config --env X=oauth.domain`
  renders.

## One account per email, never linked

Cognito makes a separate user (`google_<sub>`) for a Google identity, even when a password account
has the same email; AWS's answer is to link the two in a PreSignUp trigger. The kit does not link.
Linking on a matching email alone hands the older account to whoever controls the newer identity,
and a safe link needs the person to prove both at once, which is a flow of its own.

So the trigger (`duplicateEmail: 'refuse'`, the default) keeps one account per email:

| Sign-up | Refused when | Code in the browser |
|---|---|---|
| First Google sign-in | Google has not verified the email | `EmailNotVerified` |
| First Google sign-in | an account already has the email (unless it is an unconfirmed password sign-up, which proved nothing) | `EmailInUse` |
| Password sign-up | a Google account has the email | `EmailInUse` |

A password duplicate stays Cognito's own `UsernameExistsException`. The message for `EmailInUse`
says to sign in the way the account was made, not which way: sign-up already says an email is
taken, and this says no more. The trigger may call `ListUsers` on this pool and nothing else, and
fails closed: a lookup that fails fails the sign-up.

What a Google-only account sees elsewhere: a password sign-in with its email is "Incorrect email
or password"; "Forgot your password?" answers as for any address and sends nothing, since the
account has no password. An app should say near those forms that Google accounts use the Google
button.

`duplicateEmail: 'allow'` adds no trigger: one user per identity, as Cognito does by default.

## Linking, with proof of both (`duplicateEmail: 'linkWithPassword'`)

The same rules, except that a password account can take a Google identity with its email, so its
owner signs in either way to the same user: same `sub`, same data. Nothing links on a matching
email alone. Linking needs proof of both, in this order:

1. **The account.** The owner signs in with the password, and within five minutes the browser asks
   the link API (`POST /link-intent`) for a permit. API Gateway's JWT authorizer checks the access
   token (signature, expiry, issuer, this app client); the handler requires a password account
   (`username` equal to `sub`), confirmed with a verified email, signed in less than five minutes
   ago (`auth_time`). The permit (account, email, ten minutes) goes in a DynamoDB table.
2. **The Google identity.** The browser goes through Google, which Cognito checks. On a first
   sign-in, the PreSignUp trigger finds the password account with that email and spends its permit
   with a conditional delete, so one permit links once even when two sign-ins race. The permit's
   email must match the one Google verified. Then it links with `AdminLinkProviderForUser` (Google
   `Cognito_Subject` → the password account), the flow AWS documents for this.
3. **Back as the account.** Cognito still refuses that first attempt (`ACK_LINKED`), so
   `completeRedirect` goes through Google once more on its own, answering `{ status: 'redirecting' }`.
   That pass finds the identity linked and signs the account in. A second `ACK_LINKED` is a
   failure, never a loop.

Without a permit the trigger refuses with `ACK_LINK_REQUIRED` (`LinkRequired` in the browser). The
app then asks for the password, and after `signIn` calls `client.linkProviderWithRedirect({ provider,
returnTo })`. A link Cognito refuses is `LinkFailed`. Each part may do only its own job:
- the trigger: `ListUsers` and `AdminLinkProviderForUser` on this pool, `DeleteItem` on the table;
- the link handler: `AdminGetUser` on this pool, `PutItem` on the table.

What this does not do: link two provider identities to each other, link a Google account with
another email, or unlink. A Google identity that already has its own account is never merged.

## A custom domain

`customDomain: { domainName: 'auth.example.com', certificate }` in place of `domainPrefix` puts the
hosted endpoints, and the provider's redirect URI (`https://auth.example.com/oauth2/idpresponse`),
on the app's own domain. The certificate must be in us-east-1. The DNS record is the caller's: an
alias to `domain.cloudFrontEndpoint`. Cognito also requires the parent domain to resolve. With it,
Google's consent screen can name the app's own domain, which brand verification needs.

## The browser

```ts
const auth = createCognitoAuthClient({
  userPoolId, userPoolClientId,
  oauth: {
    domain: 'https://example-app-111111111111.auth.us-east-1.amazoncognito.com',
    redirectUri: `${location.origin}/auth/callback/`,
    logoutUri: `${location.origin}/`,
  },
});

await auth.signInWithRedirect({ provider: 'Google', returnTo: '/worlds/' });   // leaves the page

// On the callback page:
const result = await auth.completeRedirect();   // never rejects
if (result.status === 'failed') show(describeError(result.error));
history.replaceState(null, '', result.returnTo ?? '/');   // and drop ?code=&state= from the address
```

With the forms: `<SignUpForm providers={[{ id: 'Google' }]} returnTo="/worlds/" />`, and the same on
`SignInForm`. The button follows Google's branding guidelines (its "G", its light and dark
colours), shows "Opening Google…" while leaving, and appears only when the client has `oauth`.

How it works, and why:

- **oidc-client-ts** (Apache-2.0) builds the request and checks the answer: a PKCE S256 challenge,
  a random `state` and a `nonce` kept in `sessionStorage`, so only the tab that left can come
  back, once. It is loaded on first use, so an app that never offers a provider downloads none of it.
- **The kit checks what the library does not:** the ID token's issuer and audience and the access
  token's `client_id` and `token_use`, before anything is stored. `returnTo` must be a path on
  this site; it travels in the stored state, never in the URL.
- **The session is the kit's own**, under `aws-cognito-kit.oauth.<clientId>` in `localStorage`.
  amazon-cognito-identity-js has no redirect sign-in, and its storage layout is not an interface
  to write into, so nothing is written there. At most one of the two holds a session: completing a
  redirect ends a password session, and a password sign-in ends a Google one.
- **Refresh** uses the token endpoint's refresh grant 60 seconds before expiry. On Lite, Cognito
  sends no new refresh token; the stored one is kept. `invalid_grant` signs out; anything else is
  "cannot tell", and tokens still inside their lifetime stay in use, as for a password session.
- **Sign-out** forgets the session, revokes the refresh token at `/oauth2/revoke` and, with
  `logoutUri`, goes through the domain's `/logout`. That matters: for an hour Cognito's domain
  would otherwise sign the next "Continue with Google" straight back in as the same person, and
  on Lite there is no `prompt=select_account` to stop it. It does not sign anyone out of Google.
  `signOut({ global: true })` revokes this device's refresh token only: a provider's tokens carry
  no admin scope.
- **Other tabs** see a sign-in, refresh or sign-out through the `storage` event.

Errors, as `AuthError` codes: `FederatedSignInCancelled` (refused or cancelled at Google),
`FederatedSignInExpired` (a callback this tab did not start, or one used twice),
`EmailInUse`, `EmailNotVerified`, `FederatedSignInFailed` (anything else Cognito sent back), and
`InvalidTokenException` for tokens of another pool or client. `describeError` has a sentence for
each. AWS says Cognito's error descriptions are not fixed strings, so only the trigger's own
markers are matched in them.

## Servers

Nothing changes. A Google user's tokens are Cognito's: same issuer, same keys, same client, with
`identities` and a `google_…` username. The verifiers accept them and refuse a token Google
itself issued, whose issuer is not the pool (`scripts/cross-check` has both cases).

## Google's side

The pool needs a Google Cloud OAuth client of type "Web application" whose authorized redirect
URI is `https://<prefix>.auth.<region>.amazoncognito.com/oauth2/idpresponse`, exactly, one per
domain. Its consent screen ("Google Auth Platform": branding, audience) needs:

- **An External audience.** With only `openid email`, which Google counts as basic scopes, an app
  in Testing still works for any account; publishing it ("In production") needs no verification.
- **`amazoncognito.com` among the authorized domains**, as AWS's guide says, for the redirect URI.
  Google's brand verification asks to prove ownership of every authorized domain, which cannot be
  done for `amazoncognito.com`, so with a prefix domain Google shows the Cognito domain rather than
  the app's name and logo. A custom domain for the pool (`auth.example.com`, with an ACM
  certificate in us-east-1) is the way to the app's own name; the construct does not set one up.
- **Homepage and privacy policy URLs** on the app's own domain, for verification.

None of this can be done from CloudFormation: it is Google's console, by the owner of the project.

## Not proven here

The tests run oidc-client-ts and the adapter against a stand-in for the hosted endpoints, and the
trigger's code against a stand-in `ListUsers` (docs/testing.md). What only a real pool and a real
Google account show: Google's consent screen, Cognito's actual error redirect for a cancellation
(not documented; `access_denied` is assumed), the trigger running inside a real sign-up, and the
`/logout` cookie.
