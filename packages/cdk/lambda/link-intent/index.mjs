/* POST /link-intent, behind API Gateway's JWT authorizer (signature, expiry, issuer, this app
   client). Writes a ten-minute permit that lets the PreSignUp trigger link the next first sign-in
   through a provider with this account's email to this account (lambda/sign-up-check). Only a
   password account that signed in in the last five minutes gets one: that sign-in is the proof
   that the person asking owns the account. */

export const MAX_AUTH_AGE_SECONDS = 300;
export const PERMIT_SECONDS = 600;

const sdk = {
  async getUser(userPoolId, username) {
    const { CognitoIdentityProviderClient, AdminGetUserCommand } = await import('@aws-sdk/client-cognito-identity-provider');
    const out = await new CognitoIdentityProviderClient({}).send(new AdminGetUserCommand({ UserPoolId: userPoolId, Username: username }));
    return { status: out.UserStatus, attributes: Object.fromEntries((out.UserAttributes ?? []).map((a) => [a.Name, a.Value])) };
  },
  async putPermit(table, item) {
    const { DynamoDBClient, PutItemCommand } = await import('@aws-sdk/client-dynamodb');
    await new DynamoDBClient({}).send(
      new PutItemCommand({
        TableName: table,
        Item: { username: { S: item.username }, email: { S: item.email }, expiresAt: { N: String(item.expiresAt) } },
      }),
    );
  },
};

const answer = (statusCode, code) => ({
  statusCode,
  headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  body: code ? JSON.stringify({ code }) : '',
});

export const handle = async (event, deps = sdk, env = process.env, now = Date.now) => {
  const claims = event.requestContext?.authorizer?.jwt?.claims ?? {};
  const seconds = Math.floor(now() / 1000);
  // An ID token carries `aud`, not `client_id`, and the authorizer accepts either: only the access token is asked for.
  if (claims.token_use !== 'access') return answer(401, 'NotAuthorizedException');
  // A password account's username is its sub; a provider's account is `<provider>_<id>`.
  if (!claims.username || claims.username !== claims.sub) return answer(403, 'PasswordAccountRequired');
  const age = seconds - Number(claims.auth_time);
  if (!(age >= -60 && age <= MAX_AUTH_AGE_SECONDS)) return answer(403, 'ReauthenticationRequired');
  const user = await deps.getUser(env.USER_POOL_ID, claims.username);
  if (user.status !== 'CONFIRMED' || !user.attributes.email || user.attributes.email_verified !== 'true') return answer(403, 'PasswordAccountRequired');
  await deps.putPermit(env.LINK_INTENTS_TABLE, { username: claims.username, email: user.attributes.email.toLowerCase(), expiresAt: seconds + PERMIT_SECONDS });
  return answer(204);
};

export const handler = (event) => handle(event);
