import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { createCognitoAuthClient } from '../../src/cognito/index.js';
import type { AuthClient, RedirectResult } from '../../src/core/index.js';
import { DOMAIN, ISSUER, LINK_URL, LOGOUT, REDIRECT, federatedJwt, stubHostedDomain } from './hosted-stub.js';
import { CLIENT, POOL, stubCognito } from './stub.js';

/* The adapter, oidc-client-ts and the client library against stand-ins for Cognito's hosted
   endpoints and its user-pool API. Not Cognito and not Google: docs/testing.md says what only a
   real pool and a real Google account can show. */

let hosted: ReturnType<typeof stubHostedDomain>;
let cognito: ReturnType<typeof stubCognito>;
const clients: AuthClient[] = [];
const KEY = `aws-cognito-kit.oauth.${CLIENT}`;

const makeClient = (oauth: { logoutUri?: string } = { logoutUri: LOGOUT }): AuthClient => {
  const client = createCognitoAuthClient({
    userPoolId: POOL,
    userPoolClientId: CLIENT,
    authFlowType: 'USER_PASSWORD_AUTH',
    refreshLeadSeconds: 0,
    oauth: { domain: DOMAIN, redirectUri: REDIRECT, linkIntentUrl: LINK_URL, ...oauth },
    navigate: (url) => hosted.navigate(url),
  });
  clients.push(client);
  return client;
};

/** Leaves for Google, comes back with a code, and finishes. */
const signInWithGoogle = async (client: AuthClient, returnTo?: string): Promise<RedirectResult> => {
  await client.signInWithRedirect({ provider: 'Google', returnTo });
  return client.completeRedirect(hosted.callback());
};

beforeEach(() => {
  cognito = stubCognito();
  hosted = stubHostedDomain();
});

afterEach(() => {
  for (const client of clients.splice(0)) client.dispose();
});

describe('starting a sign-in with Google', () => {
  it('leaves for the pool domain with the code grant, an S256 PKCE challenge, state, nonce and Google named', async () => {
    const client = makeClient();
    expect(client.redirectSignIn).toBe(true);
    await client.signInWithRedirect({ provider: 'Google', returnTo: '/worlds/moon/' });
    const url = hosted.authorizations[0]!;
    expect(`${url.origin}${url.pathname}`).toBe(`${DOMAIN}/oauth2/authorize`);
    const params = Object.fromEntries(url.searchParams);
    expect(params).toMatchObject({
      client_id: CLIENT,
      redirect_uri: REDIRECT,
      response_type: 'code',
      scope: 'openid email',
      code_challenge_method: 'S256',
      identity_provider: 'Google',
    });
    expect(params.code_challenge).toMatch(/^[\w-]{43}$/);
    expect(params.state).toMatch(/^[\w-]{16,}$/);
    expect(params.nonce).toMatch(/^[\w-]{20,}$/);
    // Where to come back to stays in this tab: never in the URL, never in localStorage.
    expect(url.toString()).not.toContain('moon');
    expect(JSON.stringify({ ...localStorage })).not.toContain('moon');
    expect(Object.keys(sessionStorage).some((k) => k.startsWith('aws-cognito-kit.pending.'))).toBe(true);
    expect(client.getState().status).not.toBe('authenticated');
  });

  it.each(['//evil.example/', 'https://evil.example/', '/\\evil.example', 'javascript:alert(1)', 'worlds/'])('refuses to come back to %s', async (returnTo) => {
    const client = makeClient();
    await expect(client.signInWithRedirect({ provider: 'Google', returnTo })).rejects.toMatchObject({ code: 'InvalidParameterException' });
    expect(hosted.authorizations).toHaveLength(0);
  });

  it('is not offered by a client without oauth: no redirect, NotSupported', async () => {
    const client = createCognitoAuthClient({ userPoolId: POOL, userPoolClientId: CLIENT });
    clients.push(client);
    expect(client.redirectSignIn).toBe(false);
    await expect(client.signInWithRedirect({ provider: 'Google' })).rejects.toMatchObject({ code: 'NotSupported' });
    expect(await client.completeRedirect(`${REDIRECT}?code=x&state=y`)).toMatchObject({ status: 'failed', error: { code: 'NotSupported' } });
  });
});

describe('coming back', () => {
  it('exchanges the code with the PKCE verifier and signs the Google user in, returning where asked', async () => {
    const client = makeClient();
    expect(await signInWithGoogle(client, '/worlds/moon/')).toEqual({ status: 'signedIn', returnTo: '/worlds/moon/' });
    expect(hosted.count('/oauth2/token')).toBe(1);
    const state = client.getState();
    expect(state.status).toBe('authenticated');
    expect(state.session).toMatchObject({ email: 'ada@gmail.example', username: 'google_f0000000-0000-4000-8000-000000000001' });
    // The tokens are Cognito's, for this pool and client, which is what a server verifies.
    expect(state.session!.claims).toMatchObject({ iss: ISSUER, aud: CLIENT, token_use: 'id' });
    expect(Object.keys(sessionStorage).filter((k) => k.startsWith('aws-cognito-kit.pending.'))).toEqual([]);
    // The client library's own keys are untouched.
    expect(Object.keys(localStorage).filter((k) => k.startsWith('CognitoIdentityServiceProvider.'))).toEqual([]);
  });

  it('a callback used twice is refused the second time, without a second token request', async () => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google' });
    const url = hosted.callback();
    expect((await client.completeRedirect(url)).status).toBe('signedIn');
    expect(await client.completeRedirect(url)).toMatchObject({ status: 'failed', error: { code: 'FederatedSignInExpired' } });
    expect(hosted.count('/oauth2/token')).toBe(1);
  });

  it('a callback this tab did not start (another tab, or forged) is refused before any token request', async () => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google' });
    const url = hosted.callback();
    sessionStorage.clear();
    expect(await client.completeRedirect(url)).toMatchObject({ status: 'failed', error: { code: 'FederatedSignInExpired' } });
    expect(await client.completeRedirect(url.replace(/state=[^&]+/, 'state=forged'))).toMatchObject({ status: 'failed' });
    expect(hosted.count('/oauth2/token')).toBe(0);
    expect(localStorage.getItem(KEY)).toBeNull();
  });

  it('a code exchanged with the wrong verifier is refused by the token endpoint, and nothing is stored', async () => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google' });
    const url = hosted.callback();
    for (const key of Object.keys(sessionStorage)) {
      const pending = JSON.parse(sessionStorage.getItem(key)!) as { code_verifier: string };
      sessionStorage.setItem(key, JSON.stringify({ ...pending, code_verifier: 'x'.repeat(64) }));
    }
    expect(await client.completeRedirect(url)).toMatchObject({ status: 'failed', error: { code: 'NotAuthorizedException' } });
    expect(localStorage.getItem(KEY)).toBeNull();
  });

  it.each([
    ['another app client', { aud: 'someotherclient' }, {}],
    ['another pool', { iss: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_OTHER' }, {}],
    ['an access token of another client', {}, { client_id: 'someotherclient' }],
    ['an access token passed off as an ID token', { token_use: 'access' }, {}],
    ['another nonce', { nonce: 'not-the-one-sent' }, {}],
  ])('tokens for %s are refused and never stored', async (_, id, access) => {
    hosted.tamper((use) => (use === 'id' ? id : access));
    const client = makeClient();
    const result = await signInWithGoogle(client);
    expect(result.status).toBe('failed');
    expect(localStorage.getItem(KEY)).toBeNull();
    expect((await client.loadSession()).status).toBe('anonymous');
  });

  it('a cancellation at Google comes back as FederatedSignInCancelled, with the path it was started from', async () => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google', returnTo: '/worlds/mars/' });
    const result = await client.completeRedirect(hosted.error('access_denied', 'User cancelled login'));
    expect(result).toMatchObject({ status: 'failed', error: { code: 'FederatedSignInCancelled' }, returnTo: '/worlds/mars/' });
    expect(hosted.count('/oauth2/token')).toBe(0);
  });

  it.each([
    ['PreSignUp failed with error ACK_EMAIL_IN_USE. ', 'EmailInUse'],
    ['PreSignUp failed with error ACK_EMAIL_NOT_VERIFIED.', 'EmailNotVerified'],
    ['Something else went wrong', 'FederatedSignInFailed'],
  ])('a refusal "%s" comes back as %s', async (description, code) => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google' });
    expect(await client.completeRedirect(hosted.error('invalid_request', description))).toMatchObject({ status: 'failed', error: { code } });
  });

  it('a token endpoint it cannot reach is a failure that says so, and stores nothing', async () => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google' });
    const url = hosted.callback();
    hosted.setNetwork(false);
    expect(await client.completeRedirect(url)).toMatchObject({ status: 'failed', error: { code: 'TypeError' } });
    expect(localStorage.getItem(KEY)).toBeNull();
  });

  it('ends a password session held in the same browser: one identity at a time', async () => {
    const client = makeClient();
    await client.signIn({ username: 'ada', password: 'Correct-Horse-1' });
    expect(client.getState().session?.username).toBe('ada');
    await signInWithGoogle(client);
    expect(client.getState().session?.username).toMatch(/^google_/);
    expect(cognito.count('RevokeToken')).toBe(1);
    expect(Object.keys(localStorage).filter((k) => k.startsWith('CognitoIdentityServiceProvider.') && k.endsWith('Token'))).toEqual([]);
  });

  it('a password sign-in ends the Google session, revoking its refresh token, without leaving the page', async () => {
    const client = makeClient();
    await signInWithGoogle(client);
    const leftBefore = hosted.authorizations.length;
    await client.signIn({ username: 'ada', password: 'Correct-Horse-1' });
    expect(client.getState().session?.username).toBe('ada');
    expect(localStorage.getItem(KEY)).toBeNull();
    expect([...hosted.revoked]).toEqual(['hosted-refresh-f0000000-0000-4000-8000-000000000001']);
    expect(hosted.authorizations).toHaveLength(leftBefore);
  });
});

describe('the Google session afterwards', () => {
  it('survives a reload: a new client reads it back', async () => {
    await signInWithGoogle(makeClient());
    const reloaded = makeClient();
    expect((await reloaded.loadSession()).status).toBe('authenticated');
    expect(hosted.count('/oauth2/token')).toBe(1);
  });

  it('is refreshed near expiry with the refresh token, which is kept since Cognito sends no new one', async () => {
    const client = makeClient();
    await signInWithGoogle(client);
    const stored = JSON.parse(localStorage.getItem(KEY)!) as { expiresAt: number };
    localStorage.setItem(KEY, JSON.stringify({ ...stored, expiresAt: Math.floor(Date.now() / 1000) + 30 }));
    const before = client.getState().session!.accessToken;
    await client.loadSession();
    const refresh = hosted.requests.filter((r) => r.form.get('grant_type') === 'refresh_token');
    expect(refresh).toHaveLength(1);
    expect(refresh[0]!.form.get('refresh_token')).toBe('hosted-refresh-f0000000-0000-4000-8000-000000000001');
    expect(client.getState().session!.accessToken).not.toBe(before);
    expect(JSON.parse(localStorage.getItem(KEY)!)).toMatchObject({ refreshToken: 'hosted-refresh-f0000000-0000-4000-8000-000000000001' });
  });

  it('forceRefresh refreshes now', async () => {
    const client = makeClient();
    await signInWithGoogle(client);
    await client.loadSession({ forceRefresh: true });
    expect(hosted.requests.filter((r) => r.form.get('grant_type') === 'refresh_token')).toHaveLength(1);
  });

  it('a revoked refresh token signs the user out, and the stored session goes', async () => {
    hosted.setLifetime(30);
    const client = makeClient();
    await signInWithGoogle(client);
    hosted.revoked.add('hosted-refresh-f0000000-0000-4000-8000-000000000001');
    expect((await client.loadSession()).status).toBe('anonymous');
    expect(localStorage.getItem(KEY)).toBeNull();
  });

  it('an outage keeps tokens still inside their lifetime, and makes an expired session "cannot tell", never signed out', async () => {
    hosted.setLifetime(30);
    const client = makeClient();
    await signInWithGoogle(client);
    hosted.setNetwork(false);
    expect((await client.loadSession()).status).toBe('authenticated');

    const stored = JSON.parse(localStorage.getItem(KEY)!) as { expiresAt: number };
    localStorage.setItem(KEY, JSON.stringify({ ...stored, expiresAt: Math.floor(Date.now() / 1000) - 10 }));
    expect((await client.loadSession()).status).toBe('unavailable');
    expect(client.getState().status).toBe('authenticated');
    expect(localStorage.getItem(KEY)).not.toBeNull();
    hosted.setNetwork(true);
    expect((await client.loadSession()).status).toBe('authenticated');
  });

  it('refuses a refresh that comes back for another user', async () => {
    const client = makeClient();
    await signInWithGoogle(client);
    hosted.tamper((use) => (use === 'id' ? { sub: 'someone-else' } : {}));
    expect((await client.loadSession({ forceRefresh: true })).status).toBe('unavailable');
    expect(client.getState().session?.userId).toBe('f0000000-0000-4000-8000-000000000001');
  });

  it('signing out forgets it, revokes the refresh token and ends the domain session through /logout', async () => {
    const client = makeClient();
    await signInWithGoogle(client);
    await client.signOut();
    expect(client.getState().status).toBe('anonymous');
    expect(localStorage.getItem(KEY)).toBeNull();
    expect(hosted.requests.find((r) => r.path === '/oauth2/revoke')?.form.get('token')).toBe('hosted-refresh-f0000000-0000-4000-8000-000000000001');
    const logout = hosted.authorizations[hosted.authorizations.length - 1]!;
    expect(`${logout.origin}${logout.pathname}`).toBe(`${DOMAIN}/logout`);
    expect(Object.fromEntries(logout.searchParams)).toEqual({ client_id: CLIENT, logout_uri: LOGOUT });
  });

  it('signing out offline still forgets it, and without logoutUri stays on the page', async () => {
    const client = makeClient({});
    await signInWithGoogle(client);
    const left = hosted.authorizations.length;
    hosted.setNetwork(false);
    await client.signOut();
    expect(client.getState().status).toBe('anonymous');
    expect(localStorage.getItem(KEY)).toBeNull();
    expect(hosted.authorizations).toHaveLength(left);
  });

  it('another tab signing out is seen here', async () => {
    const client = makeClient();
    await signInWithGoogle(client);
    const old = localStorage.getItem(KEY);
    localStorage.removeItem(KEY);
    window.dispatchEvent(new StorageEvent('storage', { key: KEY, oldValue: old, newValue: null, storageArea: localStorage }));
    expect(client.getState().status).toBe('anonymous');
  });

  it('another tab signing in is seen here', async () => {
    const other = makeClient();
    await signInWithGoogle(other);
    const value = localStorage.getItem(KEY);
    localStorage.removeItem(KEY);
    const client = makeClient();
    await client.ready();
    expect(client.getState().status).toBe('anonymous');
    localStorage.setItem(KEY, value!);
    window.dispatchEvent(new StorageEvent('storage', { key: KEY, oldValue: null, newValue: value, storageArea: localStorage }));
    await new Promise((resolve) => setTimeout(resolve, 0));
    await client.loadSession();
    expect(client.getState().status).toBe('authenticated');
  });

  it('unreadable stored data counts as signed out', async () => {
    localStorage.setItem(KEY, '{not json');
    expect((await makeClient().loadSession()).status).toBe('anonymous');
    localStorage.setItem(KEY, JSON.stringify({ idToken: federatedJwt('id', { sub: 's', email: 'e' }) }));
    expect((await makeClient().loadSession()).status).toBe('anonymous');
  });
});

describe('linking Google to a password account', () => {
  it('a refusal for an email with a password account comes back as LinkRequired, with where it started', async () => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google', returnTo: '/worlds/moon/' });
    const result = await client.completeRedirect(hosted.error('invalid_request', 'PreSignUp failed with error ACK_LINK_REQUIRED.'));
    expect(result).toMatchObject({ status: 'failed', error: { code: 'LinkRequired' }, returnTo: '/worlds/moon/' });
    expect(localStorage.getItem(KEY)).toBeNull();
  });

  it('after a password sign-in: asks the link API with that session\'s access token, then leaves for Google', async () => {
    const client = makeClient();
    await client.signIn({ username: 'ada', password: 'Correct-Horse-1' });
    const access = client.getState().session!.accessToken;
    await client.linkProviderWithRedirect({ provider: 'Google', returnTo: '/worlds/moon/' });
    expect(hosted.linkRequests).toEqual([{ authorization: `Bearer ${access}` }]);
    const authorize = hosted.authorizations[hosted.authorizations.length - 1]!;
    expect(`${authorize.origin}${authorize.pathname}`).toBe(`${DOMAIN}/oauth2/authorize`);
    expect(authorize.searchParams.get('identity_provider')).toBe('Google');
  });

  it('without a password session there is nothing to prove ownership with: no request, no redirect', async () => {
    const client = makeClient();
    await expect(client.linkProviderWithRedirect({ provider: 'Google' })).rejects.toMatchObject({ code: 'PasswordAccountRequired' });
    expect(hosted.linkRequests).toHaveLength(0);
    expect(hosted.authorizations).toHaveLength(0);
  });

  it.each([
    [403, 'ReauthenticationRequired'],
    [403, 'PasswordAccountRequired'],
    [401, undefined],
  ])('the link API refusing (%i %s) stops there: no redirect', async (status, code) => {
    const client = makeClient();
    await client.signIn({ username: 'ada', password: 'Correct-Horse-1' });
    hosted.answerLink(status, code);
    await expect(client.linkProviderWithRedirect({ provider: 'Google' })).rejects.toMatchObject({ code: code ?? 'NotAuthorizedException' });
    expect(hosted.authorizations).toHaveLength(0);
  });

  it('just linked: goes through Google once more on its own, with the same return path, and says it is leaving', async () => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google', returnTo: '/worlds/moon/' });
    const result = await client.completeRedirect(hosted.error('invalid_request', 'PreSignUp failed with error ACK_LINKED.'));
    expect(result).toEqual({ status: 'redirecting' });
    expect(hosted.authorizations).toHaveLength(2);
    // The second pass, back from Google, signs in and returns where the first one started.
    expect(await client.completeRedirect(hosted.callback())).toEqual({ status: 'signedIn', returnTo: '/worlds/moon/' });
  });

  it('a second "just linked" on the retry is a failure, never a loop', async () => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google' });
    expect((await client.completeRedirect(hosted.error('invalid_request', 'ACK_LINKED'))).status).toBe('redirecting');
    expect(await client.completeRedirect(hosted.error('invalid_request', 'ACK_LINKED'))).toMatchObject({ status: 'failed', error: { code: 'ProviderLinked' } });
    expect(hosted.authorizations).toHaveLength(2);
  });

  it('LINK_FAILED is a failure with its own code', async () => {
    const client = makeClient();
    await client.signInWithRedirect({ provider: 'Google' });
    expect(await client.completeRedirect(hosted.error('invalid_request', 'PreSignUp failed with error ACK_LINK_FAILED.'))).toMatchObject({ status: 'failed', error: { code: 'LinkFailed' } });
  });

  it('a client without linkIntentUrl cannot link', async () => {
    const client = makeClient({ logoutUri: LOGOUT, linkIntentUrl: undefined } as never);
    await client.signIn({ username: 'ada', password: 'Correct-Horse-1' });
    await expect(client.linkProviderWithRedirect({ provider: 'Google' })).rejects.toMatchObject({ code: 'NotSupported' });
  });
});
