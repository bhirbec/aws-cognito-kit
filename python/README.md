# aws-cognito-kit (Python)

Verify Amazon Cognito user-pool tokens on a server. Part of
[aws-cognito-kit](https://github.com/bhirbec/aws-cognito-kit); the repository's README has the
install lines, and `docs/verifying-tokens.md` the rules and error codes.

```python
from aws_cognito_kit import CognitoConfig, CognitoVerifier

verifier = CognitoVerifier(
  CognitoConfig(
    region="us-east-1",
    user_pool_id="us-east-1_EXAMPLE",
    client_ids=("exampleclientid",),
    token_use="id",
  )
)
claims = verifier.verify_header(request.headers.get("Authorization"))
```
