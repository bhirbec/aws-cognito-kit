/* Cognito PreSignUp trigger: one account per email. A first sign-in through a provider is refused
   when the provider has not verified the email or when another account has it; a password sign-up
   is refused when a provider's account has it (a password account with that email is Cognito's own
   UsernameExistsException). Matching emails alone never link: with LINK_INTENTS_TABLE set
   (`duplicateEmail: 'linkWithPassword'`), a password account takes the provider identity only when
   its owner has just signed in with the password and asked for it (lambda/link-intent), and the
   provider vouches for the same email. The browser kit recognises the codes thrown here
   (packages/web/src/cognito/oauth.ts). */

export const EMAIL_IN_USE = 'ACK_EMAIL_IN_USE';
export const EMAIL_NOT_VERIFIED = 'ACK_EMAIL_NOT_VERIFIED';
/** A password account has the email: its owner can link by signing in with the password first. */
export const LINK_REQUIRED = 'ACK_LINK_REQUIRED';
/** Linked just now. Cognito still refuses this first attempt, so the browser goes through the provider once more and comes back as the password account. */
export const LINKED = 'ACK_LINKED';
export const LINK_FAILED = 'ACK_LINK_FAILED';

// An unconfirmed password sign-up has proven nothing, so it must not keep the email's owner out.
const UNPROVEN = new Set(['UNCONFIRMED']);
// The names AdminLinkProviderForUser knows providers by; Cognito lowercases them in usernames.
const PROVIDERS = ['Google'];

const sdk = {
  async listUsersByEmail(userPoolId, email) {
    const { CognitoIdentityProviderClient, ListUsersCommand } = await import('@aws-sdk/client-cognito-identity-provider');
    const client = new CognitoIdentityProviderClient({});
    const quoted = (value) => `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
    const users = new Map();
    // Exact match only, so the lower-cased form is asked too.
    for (const value of new Set([email, email.toLowerCase()])) {
      const out = await client.send(new ListUsersCommand({ UserPoolId: userPoolId, Filter: `email = ${quoted(value)}`, Limit: 10 }));
      for (const user of out.Users ?? []) users.set(user.Username, user);
    }
    return [...users.values()];
  },
  /** Spends the permit `username` holds for `email`, if one is still valid; true when it did. Conditional, so two sign-ins cannot both spend it. */
  async spendPermit(table, username, email, nowSeconds) {
    const { DynamoDBClient, DeleteItemCommand, ConditionalCheckFailedException } = await import('@aws-sdk/client-dynamodb');
    try {
      await new DynamoDBClient({}).send(
        new DeleteItemCommand({
          TableName: table,
          Key: { username: { S: username } },
          ConditionExpression: 'email = :email AND expiresAt > :now',
          ExpressionAttributeValues: { ':email': { S: email.toLowerCase() }, ':now': { N: String(nowSeconds) } },
        }),
      );
      return true;
    } catch (error) {
      if (error instanceof ConditionalCheckFailedException || error?.name === 'ConditionalCheckFailedException') return false;
      throw error;
    }
  },
  async link(userPoolId, username, provider, subject) {
    const { CognitoIdentityProviderClient, AdminLinkProviderForUserCommand } = await import('@aws-sdk/client-cognito-identity-provider');
    await new CognitoIdentityProviderClient({}).send(
      new AdminLinkProviderForUserCommand({
        UserPoolId: userPoolId,
        DestinationUser: { ProviderName: 'Cognito', ProviderAttributeValue: username },
        SourceUser: { ProviderName: provider, ProviderAttributeName: 'Cognito_Subject', ProviderAttributeValue: subject },
      }),
    );
  },
};

/** `google_1234…` → `{ provider: 'Google', subject: '1234…' }`, or null for a provider this does not link. */
const identityOf = (userName) => {
  const at = userName.indexOf('_');
  const provider = PROVIDERS.find((p) => p.toLowerCase() === userName.slice(0, at).toLowerCase());
  return provider && at > 0 ? { provider, subject: userName.slice(at + 1) } : null;
};

export const check = async (event, deps = sdk, env = process.env, now = Date.now) => {
  const external = event.triggerSource === 'PreSignUp_ExternalProvider';
  if (!external && event.triggerSource !== 'PreSignUp_SignUp') return event;
  const { email, email_verified: verified } = event.request.userAttributes ?? {};
  if (external && (!email || verified !== 'true')) throw new Error(EMAIL_NOT_VERIFIED);
  if (!email) return event;

  const others = (await deps.listUsersByEmail(event.userPoolId, email)).filter((user) => user.Username !== event.userName);
  if (!external) {
    if (others.some((user) => user.UserStatus === 'EXTERNAL_PROVIDER')) throw new Error(EMAIL_IN_USE);
    return event;
  }
  if (others.some((user) => user.UserStatus === 'EXTERNAL_PROVIDER')) throw new Error(EMAIL_IN_USE);
  const owner = others.find((user) => !UNPROVEN.has(user.UserStatus));
  if (!owner) return event;

  const table = env.LINK_INTENTS_TABLE;
  const identity = identityOf(event.userName);
  if (!table || !identity) throw new Error(EMAIL_IN_USE);
  if (!(await deps.spendPermit(table, owner.Username, email, Math.floor(now() / 1000)))) throw new Error(LINK_REQUIRED);
  try {
    await deps.link(event.userPoolId, owner.Username, identity.provider, identity.subject);
  } catch (error) {
    console.error('link failed', error?.name);
    throw new Error(LINK_FAILED);
  }
  throw new Error(LINKED);
};

export const handler = (event) => check(event);
