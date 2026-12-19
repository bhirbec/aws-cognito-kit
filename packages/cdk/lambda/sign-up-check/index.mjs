/* Cognito PreSignUp trigger: one account per email, and never linked. A first sign-in through a
   provider is refused when the provider has not verified the email or when an account already
   has it; a password sign-up is refused when a provider's account has it (a password account
   with that email is Cognito's own UsernameExistsException). Linking two accounts on a matching
   email alone would hand the older one to whoever controls the newer identity. The browser kit
   recognises the two codes thrown here (packages/web/src/core/errors.ts). */

export const EMAIL_IN_USE = 'ACK_EMAIL_IN_USE';
export const EMAIL_NOT_VERIFIED = 'ACK_EMAIL_NOT_VERIFIED';

// An unconfirmed password sign-up has proven nothing, so it must not keep the email's owner out.
const UNPROVEN = new Set(['UNCONFIRMED']);

/** The pool's users whose email is `email`, as ListUsers returns them. Exact match, so the lower-cased form is asked too. */
const listUsersByEmail = async (userPoolId, email) => {
  const { CognitoIdentityProviderClient, ListUsersCommand } = await import('@aws-sdk/client-cognito-identity-provider');
  const client = new CognitoIdentityProviderClient({});
  const quoted = (value) => `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  const users = new Map();
  for (const value of new Set([email, email.toLowerCase()])) {
    const out = await client.send(new ListUsersCommand({ UserPoolId: userPoolId, Filter: `email = ${quoted(value)}`, Limit: 10 }));
    for (const user of out.Users ?? []) users.set(user.Username, user);
  }
  return [...users.values()];
};

export const check = async (event, listUsers = listUsersByEmail) => {
  const external = event.triggerSource === 'PreSignUp_ExternalProvider';
  if (!external && event.triggerSource !== 'PreSignUp_SignUp') return event;
  const { email, email_verified: verified } = event.request.userAttributes ?? {};
  if (external && (!email || verified !== 'true')) throw new Error(EMAIL_NOT_VERIFIED);
  if (!email) return event;

  const others = (await listUsers(event.userPoolId, email)).filter((user) => user.Username !== event.userName);
  const taken = others.some((user) =>
    external ? !UNPROVEN.has(user.UserStatus) : user.UserStatus === 'EXTERNAL_PROVIDER',
  );
  if (taken) throw new Error(EMAIL_IN_USE);
  return event;
};

export const handler = (event) => check(event);
