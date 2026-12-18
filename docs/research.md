# What this was built on

Checked on 2026-12-18 against the sources named. Version-sensitive: recheck before relying on it.

## The browser client library changed under us

`amazon-cognito-identity-js` 10.0.0 was published on 2026-12-10 from a new repository,
[aws/amazon-cognito-identity-js](https://github.com/aws/amazon-cognito-identity-js). It is a
rewrite: one `CognitoAuth` object with promise methods named after Amplify v6, no AWS SDK or
Amplify dependency, Apache-2.0. Version 6 (`CognitoUserPool`, `CognitoUser`, callbacks) continues
only as the `stable-5` tag (6.3.22, 2026-10-13). From the version 10 README and code:

- It reads and writes version 6's storage keys, so a signed-in user stays signed in.
- Refresh uses `GetTokensFromRefreshToken`, which works with refresh-token rotation on or off.
  The older `REFRESH_TOKEN_AUTH` flow does not work once rotation is on
  ([Refresh tokens](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-refresh-token.html)).
  An earlier note that the library blocks rotation is true of version 6 only.
- A failed early refresh returns the still-valid tokens; an expired session whose refresh fails
  for a passing reason throws; a rejected refresh token clears the session.
- `signOut` revokes the refresh token with Cognito, which version 6 did only when asked.
- Network errors, 5xx and throttling are retried three times with backoff before it gives up.

The kit's adapter targets version 10, behind a port, so the choice is one file. It is a
week-old major: the first consumer validated it against its own pool before adopting it.

## Token verification

AWS's page ([Verifying a JSON Web Token](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html))
lists: signature by `kid` against the pool's JWKS, `exp`, `aud` (ID token) or `client_id` (access
token), `iss`, `token_use`. Pools sign with RS256. It advises caching keys by `kid` and refetching
on an unknown one, and notes that offline checks cannot see revocation. For Node it recommends
`aws-jwt-verify`; for other languages, any reputable JWT library.

## CloudFormation and the pool

- No property of `AWS::Cognito::UserPool` is documented as requiring replacement; on
  `AWS::Cognito::UserPoolClient`, `GenerateSecret` and `UserPoolId` are. The replacement risk in
  a refactor is therefore the logical ID.
- `PreventUserExistenceErrors` defaults to `LEGACY` when omitted; token revocation is on for new
  clients; `UserPoolTier` defaults to `ESSENTIALS` for new pools.
- A CustomMessage trigger receives `CustomMessage_SignUp`, `_ResendCode`, `_ForgotPassword`,
  `_AdminCreateUser`, `_UpdateUserAttribute`, `_VerifyUserAttribute`, `_Authentication`; its email
  must contain the code placeholder and may be 20,000 characters
  ([Custom message trigger](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-message.html)).

## Lambda runtimes

Supported Node.js runtimes are 22, 24 and 26. `nodejs18.x` was deprecated on 2025-09-01,
`nodejs20.x` on 2026-04-30 and `provided.al2` on 2026-07-31; updates to existing functions on
them are blocked from 2027-08-31
([Runtime support policy](https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.html)).
The construct defaults to Node.js 24, the newest that the minimum supported `aws-cdk-lib`
(2.272.0) knows.

## Passwords and email

- Cognito's special characters are `^ $ * . [ ] { } ( ) ? " ! @ # % & / \ , > < ' : ; | _ ~ ` = + -`
  and a space that is neither first nor last
  ([Password requirements](https://docs.aws.amazon.com/cognito/latest/developerguide/managing-users-passwords.html)).
  `checkPassword` uses exactly this list.
- To send through SES, the identity must already be verified and the account out of the SES
  sandbox; Cognito creates only a service-linked role
  ([Email settings](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-email.html)).

## Browser CSS

The stylesheet needs `light-dark()` and `color-mix()`. From MDN's compatibility data as recalled,
not rechecked today: `color-mix()` shipped in every major browser in 2023 and `light-dark()` by
May 2024. The browser suite exercises both in Chromium only.

## Licences

See THIRD_PARTY_NOTICES.md. Every dependency is MIT, Apache-2.0 or BSD, none is embedded, and the
Go package has none.

## Not verified

Cognito pricing and free-tier accounting, the feature plan of any particular pool, Google's
verification rules for OAuth clients, and how `UpdateUserPool` treats settings a template omits.
None of them is assumed by the code.
