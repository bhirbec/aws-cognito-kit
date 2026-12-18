import { describe, expect, it, vi } from 'vitest';

import { createAuthClient, type AuthState } from '../../src/core/index.js';
import { createFakeBackend, fakeJwt } from '../../src/testing/index.js';

const ADA = { email: 'ada@example.com', password: 'Correct-Horse-1' };
const HOUR = 3600_000;

/** A fake pool on a clock the test moves. */
const setup = (options: { signedIn?: boolean; lead?: number } = {}) => {
  let time = Date.UTC(2026, 0, 1);
  const now = () => time;
  const backend = createFakeBackend({ users: [ADA], signedInAs: options.signedIn ? ADA.email : undefined, now });
  const client = createAuthClient({ backend, now, refreshLeadSeconds: options.lead ?? 0 });
  return { backend, client, advance: (ms: number) => void (time += ms) };
};

const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

describe('loadSession', () => {
  it('reports a visitor as anonymous and a stored session as authenticated', async () => {
    const visitor = setup();
    expect(visitor.client.getState().status).toBe('loading');
    expect(await visitor.client.loadSession()).toEqual({ status: 'anonymous' });
    expect(visitor.client.getState()).toEqual({ status: 'anonymous', session: null, error: null });

    const user = setup({ signedIn: true });
    const result = await user.client.loadSession();
    expect(result.status).toBe('authenticated');
    const state = user.client.getState();
    expect(state.status).toBe('authenticated');
    expect(state.session).toMatchObject({ email: ADA.email, userId: 'fake-sub-1', username: 'fake-sub-1' });
  });

  it('is single-flight: concurrent callers share one backend call and one refresh', async () => {
    const { backend, client, advance } = setup({ signedIn: true });
    await client.loadSession();
    advance(2 * HOUR);
    const release = backend.hold('fetchSession');
    const calls = [client.loadSession(), client.loadSession(), client.getToken('id'), client.authHeader('id')];
    release();
    const [a, b, token, header] = await Promise.all(calls);
    expect(a).toBe(b);
    expect(backend.calls.fetchSession).toBe(2); // the first load, then one for all four
    expect(backend.calls.refresh).toBe(1);
    expect(header).toEqual({ Authorization: `Bearer ${token as string}` });
  });

  it('refreshes an expired ID token silently instead of signing the user out', async () => {
    const { backend, client, advance } = setup({ signedIn: true });
    const before = await client.getToken('id');
    advance(2 * HOUR);
    const after = await client.getToken('id');
    expect(after).not.toBeNull();
    expect(after).not.toBe(before);
    expect(backend.calls.refresh).toBe(1);
    expect(client.getState().status).toBe('authenticated');
  });

  it('never rejects, whatever the backend throws', async () => {
    const { backend, client } = setup({ signedIn: true });
    backend.failNext('fetchSession', 'InternalErrorException');
    await expect(client.loadSession()).resolves.toMatchObject({ status: 'unavailable' });
    backend.fetchSession = () => Promise.reject('a string, not an error');
    await expect(client.loadSession()).resolves.toMatchObject({ status: 'unavailable', error: { code: 'Unknown' } });
  });
});

describe('a failed check: transient failure versus a real sign-out', () => {
  it.each([
    'NetworkError',
    'RequestTimeoutError',
    'TooManyRequestsException',
    'InternalErrorException',
    'TypeError',
    'SomethingAwsAddsNextYear',
  ])('%s leaves the held session alone and reports unavailable', async (code) => {
    const { backend, client } = setup({ signedIn: true });
    await client.loadSession();
    const held = client.getState().session;
    backend.failNext('fetchSession', code);
    const result = await client.loadSession();
    expect(result).toMatchObject({ status: 'unavailable', error: { code } });
    expect(client.getState()).toMatchObject({ status: 'authenticated', session: held, error: { code } });
  });

  it.each([
    'NotAuthorizedException',
    'UserNotFoundException',
    'UserNotConfirmedException',
    'PasswordResetRequiredException',
    'RefreshTokenReuseException',
    'TokenRevokedException',
  ])('%s is definite evidence: the user is signed out', async (code) => {
    const { backend, client } = setup({ signedIn: true });
    await client.loadSession();
    backend.failNext('fetchSession', code);
    expect(await client.loadSession()).toEqual({ status: 'anonymous' });
    expect(client.getState()).toEqual({ status: 'anonymous', session: null, error: null });
  });

  it('a revoked refresh token signs the user out once the ID token has expired, not before', async () => {
    const { backend, client, advance } = setup({ signedIn: true });
    await client.loadSession();
    backend.revokeRefreshToken();
    expect((await client.loadSession()).status).toBe('authenticated'); // the ID token is still good
    advance(2 * HOUR);
    expect(await client.loadSession()).toEqual({ status: 'anonymous' });
  });

  it('offline with an expired token: unavailable, session kept, and recovered on the next check', async () => {
    const { backend, client, advance } = setup({ signedIn: true });
    await client.loadSession();
    advance(2 * HOUR);
    backend.setOffline(true);
    expect((await client.loadSession()).status).toBe('unavailable');
    expect(await client.getToken('id')).toBeNull();
    expect(client.getState().status).toBe('authenticated');

    backend.setOffline(false);
    expect((await client.loadSession()).status).toBe('authenticated');
    expect(client.getState().error).toBeNull();
  });

  it('a first load that cannot tell falls to anonymous with the error, not an endless loading', async () => {
    const { backend, client } = setup({ signedIn: true });
    backend.failNext('fetchSession', 'NetworkError');
    await client.loadSession();
    expect(client.getState()).toMatchObject({ status: 'anonymous', session: null, error: { code: 'NetworkError' } });
    // The stored session was never touched: the next check finds it.
    expect((await client.loadSession()).status).toBe('authenticated');
  });

  it('a stored token that is not a JWT is "cannot tell", never a sign-out', async () => {
    const { backend, client } = setup({ signedIn: true });
    await client.loadSession();
    backend.fetchSession = async () => ({ idToken: 'garbage', accessToken: 'garbage' });
    expect(await client.loadSession()).toMatchObject({ status: 'unavailable', error: { code: 'InvalidTokenException' } });
    expect(client.getState().status).toBe('authenticated');
  });

  it('repeated identical failures do not notify subscribers again', async () => {
    const { backend, client } = setup({ signedIn: true });
    await client.loadSession();
    const listener = vi.fn();
    client.subscribe(listener);
    backend.failNext('fetchSession', 'NetworkError', 'offline', 3);
    await client.loadSession();
    await client.loadSession();
    await client.loadSession();
    expect(listener).toHaveBeenCalledTimes(1);
  });
});

describe('sign-in and sign-out against checks in flight', () => {
  it('signIn resolves only once the state is authenticated', async () => {
    const { client } = setup();
    await client.loadSession();
    expect(await client.signIn({ username: ADA.email, password: ADA.password })).toEqual({ status: 'signedIn' });
    expect(client.getState().status).toBe('authenticated');
  });

  it('a wrong password rejects with the Cognito code and changes nothing', async () => {
    const { client } = setup();
    await client.loadSession();
    await expect(client.signIn({ username: ADA.email, password: 'nope' })).rejects.toMatchObject({
      name: 'AuthError',
      code: 'NotAuthorizedException',
    });
    expect(client.getState().status).toBe('anonymous');
  });

  it('a check that answered "anonymous" before a sign-in landed cannot overwrite it', async () => {
    const { backend, client } = setup();
    // The check reads "nobody is signed in" now, and delivers that answer after the sign-in.
    const original = backend.fetchSession.bind(backend);
    let deliver!: () => void;
    backend.fetchSession = async (opts) => {
      const tokens = await original(opts);
      await new Promise<void>((resolve) => (deliver = resolve));
      return tokens;
    };
    const stale = client.loadSession();
    await tick();
    backend.fetchSession = original;

    const signIn = client.signIn({ username: ADA.email, password: ADA.password });
    await tick();
    deliver();
    await Promise.all([stale, signIn]);
    expect(client.getState().status).toBe('authenticated');
    expect((await stale).status).toBe('authenticated');
  });

  it('a check asked for during a sign-out waits for it instead of asking the backend', async () => {
    const { backend, client } = setup({ signedIn: true });
    await client.loadSession();
    const calls = backend.calls.fetchSession;
    const release = backend.hold('signOut');
    const signOut = client.signOut();
    const check = client.loadSession();
    await tick();
    expect(backend.calls.fetchSession).toBe(calls);
    release();
    await signOut;
    expect(await check).toEqual({ status: 'anonymous' });
    expect(backend.calls.fetchSession).toBe(calls + 1);
  });

  it('signOut looks signed out immediately, and a refresh in flight cannot resurrect the session', async () => {
    const { backend, client, advance } = setup({ signedIn: true });
    await client.loadSession();
    advance(2 * HOUR);

    // A refresh is running, and will come back with fresh tokens for the old identity.
    const original = backend.fetchSession.bind(backend);
    let finishRefresh!: () => void;
    backend.fetchSession = async (opts) => {
      const tokens = await original(opts);
      await new Promise<void>((resolve) => (finishRefresh = resolve));
      return tokens;
    };
    const refresh = client.loadSession();
    await tick();
    backend.fetchSession = original;

    const signOut = client.signOut();
    expect(client.getState().status).toBe('anonymous');
    finishRefresh();
    await Promise.all([refresh, signOut]);
    expect(client.getState().status).toBe('anonymous');
    expect(await refresh).toEqual({ status: 'anonymous' });
    expect(await client.getToken('id')).toBeNull();
  });

  it('a signOut the backend fails says what is true and rejects', async () => {
    const { backend, client } = setup({ signedIn: true });
    await client.loadSession();
    backend.failNext('signOut', 'InternalErrorException');
    await expect(client.signOut()).rejects.toMatchObject({ code: 'InternalErrorException' });
    expect(client.getState().status).toBe('authenticated');
  });

  it('forceRefresh waits for the check in flight, then refreshes', async () => {
    const { backend, client } = setup({ signedIn: true });
    const first = client.loadSession();
    const forced = client.loadSession({ forceRefresh: true });
    const [a, b] = await Promise.all([first, forced]);
    expect(backend.calls.refresh).toBe(1);
    expect(a.status === 'authenticated' && b.status === 'authenticated' && a.session.idToken !== b.session.idToken).toBe(true);
  });
});

describe('changes the backend reports by itself', () => {
  it('another tab signing out signs this one out without a check', async () => {
    const { backend, client } = setup({ signedIn: true });
    await client.loadSession();
    const calls = backend.calls.fetchSession;
    backend.emit('signedOut');
    expect(client.getState().status).toBe('anonymous');
    expect(backend.calls.fetchSession).toBe(calls);
  });

  it('another tab signing in, or refreshing, is picked up', async () => {
    const { backend, client } = setup();
    await client.loadSession();
    backend.emit('signedIn', ADA.email);
    await tick();
    expect(client.getState().status).toBe('authenticated');

    const before = client.getState();
    backend.emit('tokenRefresh');
    await tick();
    expect(client.getState()).toBe(before); // same tokens: the same snapshot, no re-render
  });

  it('dispose stops listening', async () => {
    const { backend, client } = setup({ signedIn: true });
    await client.loadSession();
    client.dispose();
    backend.emit('signedOut');
    expect(client.getState().status).toBe('authenticated');
  });
});

describe('the refresh timer', () => {
  it('refreshes shortly before expiry, so an open page never holds an expired token', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1) });
    const backend = createFakeBackend({ users: [ADA], signedInAs: ADA.email });
    const client = createAuthClient({ backend, refreshLeadSeconds: 30 });
    await client.loadSession();
    const first = client.getState().session!.idToken;

    await vi.advanceTimersByTimeAsync(HOUR - 31_000);
    expect(client.getState().session!.idToken).toBe(first);
    await vi.advanceTimersByTimeAsync(2_000);
    expect(client.getState().session!.idToken).not.toBe(first);
    expect(backend.calls.refresh).toBe(1);
    client.dispose();
  });

  it('a refresh that fails is not retried in a loop', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1) });
    const backend = createFakeBackend({ users: [ADA], signedInAs: ADA.email });
    const client = createAuthClient({ backend, refreshLeadSeconds: 30 });
    await client.loadSession();
    backend.setOffline(true);
    const calls = backend.calls.fetchSession;
    await vi.advanceTimersByTimeAsync(3 * HOUR);
    expect(backend.calls.fetchSession).toBe(calls + 1);
    expect(client.getState().status).toBe('authenticated');
    client.dispose();
  });

  it('is cleared by sign-out and by dispose', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1) });
    const backend = createFakeBackend({ users: [ADA], signedInAs: ADA.email });
    const client = createAuthClient({ backend, refreshLeadSeconds: 30 });
    await client.loadSession();
    expect(vi.getTimerCount()).toBe(1);
    await client.signOut();
    expect(vi.getTimerCount()).toBe(0);
    await client.signIn({ username: ADA.email, password: ADA.password });
    expect(vi.getTimerCount()).toBe(1);
    client.dispose();
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe('a device whose clock is wrong', () => {
  it('trusts tokens the backend calls valid, briefly, instead of treating them as expired forever', async () => {
    const realNow = Date.UTC(2026, 0, 1);
    const exp = Math.floor(realNow / 1000) + 3600;
    const tokens = {
      idToken: fakeJwt({ sub: 'u1', exp, token_use: 'id' }),
      accessToken: fakeJwt({ sub: 'u1', exp, token_use: 'access' }),
    };
    const backend = createFakeBackend();
    backend.fetchSession = async () => tokens;
    const deviceNow = realNow + 5 * HOUR; // this laptop is five hours ahead
    const client = createAuthClient({ backend, now: () => deviceNow, refreshLeadSeconds: 0 });

    await client.loadSession();
    const state = client.getState() as Extract<AuthState, { status: 'authenticated' }>;
    expect(state.status).toBe('authenticated');
    expect(state.session.expiresAt).toBe(deviceNow + 30_000);
  });
});

describe('the other flows', () => {
  it('pass through to the backend and turn its errors into AuthErrors', async () => {
    const { backend, client } = setup();
    const signUp = await client.signUp({ username: 'new@example.com', password: 'Pw-12345', attributes: { email: 'new@example.com' } });
    expect(signUp.status).toBe('confirmSignUp');
    await expect(client.confirmSignUp({ username: 'new@example.com', code: '000' })).rejects.toMatchObject({ code: 'CodeMismatchException' });
    await client.confirmSignUp({ username: 'new@example.com', code: backend.sentCodes.at(-1)!.code });
    expect((await client.signIn({ username: 'new@example.com', password: 'Pw-12345' })).status).toBe('signedIn');

    await client.signOut();
    await client.resetPassword({ username: ADA.email });
    await client.confirmResetPassword({ username: ADA.email, code: backend.sentCodes.at(-1)!.code, newPassword: 'Another-Pw-2' });
    expect((await client.signIn({ username: ADA.email, password: 'Another-Pw-2' })).status).toBe('signedIn');
  });

  it('asking for a code never reveals that an address has no account', async () => {
    const { backend, client } = setup();
    backend.failNext('resetPassword', 'UserNotFoundException');
    backend.failNext('resendSignUpCode', 'UserNotFoundException');
    expect(await client.resetPassword({ username: 'nobody@example.com' })).toEqual({});
    expect(await client.resendSignUpCode({ username: 'nobody@example.com' })).toEqual({});
    backend.failNext('resetPassword', 'LimitExceededException');
    await expect(client.resetPassword({ username: 'nobody@example.com' })).rejects.toMatchObject({ code: 'LimitExceededException' });
  });

  it('an unconfirmed account is a result, not an error', async () => {
    const backend = createFakeBackend({ users: [{ ...ADA, confirmed: false }] });
    const client = createAuthClient({ backend });
    expect(await client.signIn({ username: ADA.email, password: ADA.password })).toEqual({ status: 'confirmSignUp' });
    expect(client.getState().status).toBe('loading'); // nothing was decided about the session
    client.dispose();
  });

  it('ready() resolves with the state after the first check', async () => {
    const { client } = setup({ signedIn: true });
    expect((await client.ready()).status).toBe('authenticated');
  });

  it('carries the pool password policy, defaulting to Cognito\'s', () => {
    const backend = createFakeBackend();
    expect(createAuthClient({ backend }).passwordPolicy).toEqual({
      minLength: 8, requireLowercase: true, requireUppercase: true, requireDigits: true, requireSymbols: true,
    });
    expect(createAuthClient({ backend, passwordPolicy: { minLength: 12, requireSymbols: false } }).passwordPolicy).toMatchObject({
      minLength: 12, requireSymbols: false, requireDigits: true,
    });
  });
});
