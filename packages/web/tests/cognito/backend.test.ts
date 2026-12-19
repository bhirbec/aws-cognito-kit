import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { createCognitoAuthClient, createCognitoBackend } from '../../src/cognito/index.js';
import type { AuthClient } from '../../src/core/index.js';
import { CLIENT, CognitoError, POOL, key, settle, storeV6Session, storedKeys, stubCognito } from './stub.js';

/* The adapter and the real client library (amazon-cognito-identity-js 10) against a stubbed
   Cognito HTTP API. Not a Cognito end-to-end test: see docs/testing.md for what needs a pool. */

let cognito: ReturnType<typeof stubCognito>;
const clients: AuthClient[] = [];

const makeClient = (): AuthClient => {
  const client = createCognitoAuthClient({
    userPoolId: POOL,
    userPoolClientId: CLIENT,
    authFlowType: 'USER_PASSWORD_AUTH',
    refreshLeadSeconds: 0,
  });
  clients.push(client);
  return client;
};

beforeEach(() => {
  cognito = stubCognito();
  // Only the timers: the library's retry backoff is skipped, the clock stays real.
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
});

afterEach(() => {
  for (const client of clients.splice(0)) client.dispose();
  vi.unstubAllGlobals();
});

describe('sign-in', () => {
  it('stores the session under the keys version 6 and Amplify use, and reports who signed in', async () => {
    const client = makeClient();
    expect(await settle(client.signIn({ username: 'ada', password: 'Correct-Horse-1' }))).toEqual({ status: 'signedIn' });

    expect(storedKeys()).toEqual(expect.arrayContaining([
      key('LastAuthUser'), key('ada.accessToken'), key('ada.idToken'), key('ada.refreshToken'), key('ada.clockDrift'),
    ]));
    const state = client.getState();
    expect(state.status).toBe('authenticated');
    expect(state.session).toMatchObject({ userId: 'ada', username: 'ada', email: 'ada@example.com' });
    expect(state.session!.claims.token_use).toBe('id');
    expect(await client.authHeader('access')).toEqual({ Authorization: `Bearer ${localStorage.getItem(key('ada.accessToken'))}` });
  });

  it('proves the password with SRP by default: it never leaves the browser', async () => {
    const backend = createCognitoBackend({ userPoolId: POOL, userPoolClientId: CLIENT });
    cognito.override('InitiateAuth', () => {
      throw new CognitoError('NotAuthorizedException');
    });
    await expect(settle(backend.signIn({ username: 'ada', password: 'Correct-Horse-1' }))).rejects.toMatchObject({ name: 'NotAuthorizedException' });
    const { body } = cognito.requests[0]!;
    expect(body.AuthFlow).toBe('USER_SRP_AUTH');
    expect(body.AuthParameters).toHaveProperty('SRP_A');
    expect(JSON.stringify(body)).not.toContain('Correct-Horse-1');
    backend.dispose?.();
  });

  it('a wrong password is NotAuthorizedException, and an unconfirmed account is a step, not an error', async () => {
    const client = makeClient();
    await expect(settle(client.signIn({ username: 'ada', password: 'wrong' }))).rejects.toMatchObject({ code: 'NotAuthorizedException' });
    cognito.users.push({ username: 'new', password: 'Pw-123456', confirmed: false });
    expect(await settle(client.signIn({ username: 'new', password: 'Pw-123456' }))).toEqual({ status: 'confirmSignUp' });
    expect(storedKeys()).toEqual([]);
  });

  it('signing in over a stored session replaces it', async () => {
    storeV6Session('grace', 3600);
    cognito.users.push({ username: 'grace', password: 'x', confirmed: true });
    const client = makeClient();
    expect((await settle(client.loadSession())).status).toBe('authenticated');
    expect(await settle(client.signIn({ username: 'ada', password: 'Correct-Horse-1' }))).toEqual({ status: 'signedIn' });
    expect(client.getState().session!.userId).toBe('ada');
    expect(localStorage.getItem(key('LastAuthUser'))).toBe('ada');
  });
});

describe('a session stored by version 6 of the client library', () => {
  it('is picked up without a network call: the user stays signed in across the upgrade', async () => {
    storeV6Session('ada', 3600);
    const client = makeClient();
    expect((await settle(client.loadSession())).status).toBe('authenticated');
    expect(client.getState().session!.userId).toBe('ada');
    expect(cognito.requests).toEqual([]);
  });

  it('with a recorded clock drift, refreshes once to re-measure it', async () => {
    storeV6Session('ada', 3600, { clockDrift: '-3' });
    const client = makeClient();
    const before = localStorage.getItem(key('ada.idToken'));
    expect((await settle(client.loadSession())).status).toBe('authenticated');
    expect(cognito.count('GetTokensFromRefreshToken')).toBe(1);
    expect(localStorage.getItem(key('ada.idToken'))).not.toBe(before);

    await settle(client.loadSession());
    expect(cognito.count('GetTokensFromRefreshToken')).toBe(1);
  });
});

describe('an expired ID token', () => {
  beforeEach(() => storeV6Session('ada', -120));

  it('is exchanged with the refresh token, silently', async () => {
    const client = makeClient();
    const result = await settle(client.loadSession());
    expect(result.status).toBe('authenticated');
    expect(cognito.count('GetTokensFromRefreshToken')).toBe(1);
    expect(cognito.requests[0]!.body).toMatchObject({ ClientId: CLIENT, RefreshToken: 'refresh-ada' });
    expect(localStorage.getItem(key('ada.refreshToken'))).toBe('refresh-ada');
  });

  it('runs one refresh for callers that arrive together', async () => {
    const client = makeClient();
    await settle(Promise.all([client.loadSession(), client.getToken('id'), client.authHeader('access')]));
    expect(cognito.count('GetTokensFromRefreshToken')).toBe(1);
  });

  it('with the network down is "unavailable": nothing is cleared, and it recovers', async () => {
    const client = makeClient();
    const stored = storedKeys();
    cognito.setNetwork(false);
    expect(await settle(client.loadSession())).toMatchObject({ status: 'unavailable', error: { code: 'NetworkError' } });
    expect(storedKeys()).toEqual(stored);
    // A first load with nothing held shows as signed out, but the session is still there.
    expect(client.getState()).toMatchObject({ status: 'anonymous', error: { code: 'NetworkError' } });

    cognito.setNetwork(true);
    expect((await settle(client.loadSession())).status).toBe('authenticated');
  });

  it('with Cognito failing (5xx) is "unavailable" too', async () => {
    const client = makeClient();
    const stored = storedKeys();
    cognito.override('GetTokensFromRefreshToken', () => {
      throw new CognitoError('InternalErrorException', 'boom', 500);
    });
    expect(await settle(client.loadSession())).toMatchObject({ status: 'unavailable', error: { code: 'InternalErrorException' } });
    expect(storedKeys()).toEqual(stored);
  });

  it('with a revoked or expired refresh token is a real sign-out, and the stored session is cleared', async () => {
    const client = makeClient();
    cognito.revoke('refresh-ada');
    expect(await settle(client.loadSession())).toEqual({ status: 'anonymous' });
    expect(client.getState()).toEqual({ status: 'anonymous', session: null, error: null });
    expect(storedKeys()).toEqual([]);
  });
});

describe('a token close to expiry', () => {
  it('is still used when the early refresh fails for a passing reason', async () => {
    storeV6Session('ada', 30);
    cognito.setNetwork(false);
    const client = makeClient();
    expect((await settle(client.loadSession())).status).toBe('authenticated');
    expect(client.getState().error).toBeNull();
  });
});

describe('sign-out', () => {
  it('clears the stored session and revokes the refresh token', async () => {
    storeV6Session('ada', 3600);
    const client = makeClient();
    await settle(client.loadSession());
    await settle(client.signOut());
    expect(storedKeys()).toEqual([]);
    expect(cognito.requests.at(-1)).toMatchObject({ operation: 'RevokeToken', body: { Token: 'refresh-ada', ClientId: CLIENT } });
    expect(await settle(client.loadSession())).toEqual({ status: 'anonymous' });
  });

  it('still signs out locally when the revocation cannot reach Cognito', async () => {
    storeV6Session('ada', 3600);
    const client = makeClient();
    await settle(client.loadSession());
    cognito.setNetwork(false);
    await settle(client.signOut());
    expect(storedKeys()).toEqual([]);
    expect(client.getState().status).toBe('anonymous');
  });
});

describe('a build with no pool configured', () => {
  it('does not throw while the page loads: each call fails with the reason, and the app shows signed out', async () => {
    const client = createCognitoAuthClient({ userPoolId: '', userPoolClientId: '', refreshLeadSeconds: 0 });
    clients.push(client);
    const result = await settle(client.loadSession());
    expect(result.status).toBe('unavailable');
    expect(client.getState().status).toBe('anonymous');
    await expect(settle(client.signIn({ username: 'ada', password: 'x' }))).rejects.toMatchObject({ name: 'AuthError' });
    expect(cognito.requests).toEqual([]);
  });
});

describe('sign-up, confirmation and recovery', () => {
  it('sign-up sends the attributes and reports where the code went', async () => {
    const client = makeClient();
    const result = await settle(client.signUp({ username: 'new@example.com', password: 'Pw-123456', attributes: { email: 'new@example.com' } }));
    expect(result).toEqual({ status: 'confirmSignUp', userId: 'sub-of-new-user', delivery: { destination: 'n***@e***.com', medium: 'EMAIL' } });
    expect(cognito.requests[0]).toMatchObject({
      operation: 'SignUp',
      body: { ClientId: CLIENT, Username: 'new@example.com', UserAttributes: [{ Name: 'email', Value: 'new@example.com' }] },
    });
    await expect(settle(client.signUp({ username: 'new@example.com', password: 'Pw-123456' }))).rejects.toMatchObject({ code: 'UsernameExistsException' });
  });

  it('confirmation passes the code and the alias option, and a wrong code is CodeMismatchException', async () => {
    const client = makeClient();
    cognito.users.push({ username: 'new', password: 'Pw-123456', confirmed: false });
    await expect(settle(client.confirmSignUp({ username: 'new', code: '000000' }))).rejects.toMatchObject({ code: 'CodeMismatchException' });
    await settle(client.confirmSignUp({ username: 'new', code: '123456', forceAliasCreation: true }));
    expect(cognito.requests.at(-1)!.body).toMatchObject({ Username: 'new', ConfirmationCode: '123456', ForceAliasCreation: true });
    expect(await settle(client.resendSignUpCode({ username: 'new' }))).toEqual({ destination: 'n***@e***.com', medium: 'EMAIL' });
  });

  it('password reset sends a code, then sets the new password with it', async () => {
    const client = makeClient();
    expect(await settle(client.resetPassword({ username: 'ada' }))).toEqual({ destination: 'a***@e***.com', medium: 'EMAIL' });
    await expect(settle(client.confirmResetPassword({ username: 'ada', code: 'bad', newPassword: 'New-Pw-12345' }))).rejects.toMatchObject({ code: 'ExpiredCodeException' });
    await settle(client.confirmResetPassword({ username: 'ada', code: '123456', newPassword: 'New-Pw-12345' }));
    expect(await settle(client.signIn({ username: 'ada', password: 'New-Pw-12345' }))).toEqual({ status: 'signedIn' });
  });
});
