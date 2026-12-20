# Third-party notices

aws-cognito-kit is MIT-licensed (see `LICENSE`) and embeds no third-party code: nothing below
is copied into this repository or into the packages built from it. Each is an ordinary
dependency, installed from its own registry under its own licence. The Go package has no
dependency outside the Go standard library.

| Dependency | Used by | Licence |
|---|---|---|
| [amazon-cognito-identity-js](https://github.com/aws/amazon-cognito-identity-js) 10 | `aws-cognito-kit/cognito` (npm) | Apache-2.0. Its own `NOTICE` covers the jsbn code it includes. |
| [oidc-client-ts](https://github.com/authts/oidc-client-ts) 3, and its dependency [jwt-decode](https://github.com/auth0/jwt-decode) 4 | `aws-cognito-kit/cognito` (npm), loaded only for sign-in with a provider | Apache-2.0; MIT |
| [React](https://react.dev) 18 or 19 | `aws-cognito-kit/react`, `/ui` (optional peer) | MIT |
| [aws-cdk-lib](https://github.com/aws/aws-cdk), [constructs](https://github.com/aws/constructs) | `aws-cognito-kit-cdk` (peers) | Apache-2.0 |
| [PyJWT](https://github.com/jpadilla/pyjwt) | `aws_cognito_kit` (Python) | MIT |
| [cryptography](https://github.com/pyca/cryptography), through `pyjwt[crypto]` | `aws_cognito_kit` (Python) | Apache-2.0 OR BSD-3-Clause |
| [FastAPI](https://github.com/fastapi/fastapi) | `aws_cognito_kit.fastapi` (optional extra) | MIT |

The session logic in `packages/web/src/core` and the confirmation-link trigger in
`packages/cdk/lambda` began as the author's own code in a private application and were rewritten
here; no code from the AWS libraries above was copied.

"Amazon Cognito" and "AWS" are trademarks of Amazon.com, Inc. or its affiliates. This project is
not affiliated with or endorsed by Amazon.
