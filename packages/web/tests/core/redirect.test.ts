import { describe, expect, it } from 'vitest';

import { createAuthClient } from '../../src/core/index.js';
import { createFakeBackend } from '../../src/testing/index.js';

/* The core's redirect rules over the in-memory backend, which applies the kit trigger's rules:
   one account per email, verified emails only. No Cognito, no Google. */

const ADA = { email: 'ada@example.com', password: 'Correct-Horse-1' };
const setup = () => {
  const backend = createFakeBackend({ users: [ADA], providers: ['Google'] });
  return { backend, client: createAuthClient({ backend, refreshLeadSeconds: 0 }) };
};

describe('completeRedirect', () => {
  it('resolves only once the state says who signed in', async () => {
    const { backend, client } = setup();
    await client.ready();
    await client.signInWithRedirect({ provider: 'Google', returnTo: '/worlds/' });
    const result = await client.completeRedirect(backend.callbackUrl({ email: 'grace@gmail.example' }));
    expect(result).toEqual({ status: 'signedIn', returnTo: '/worlds/' });
    expect(client.getState()).toMatchObject({ status: 'authenticated', session: { email: 'grace@gmail.example' } });
  });

  it('a session check in flight across it is discarded, so it cannot report the person before', async () => {
    const { backend, client } = setup();
    await client.ready();
    await client.signInWithRedirect({ provider: 'Google' });
    const release = backend.hold('fetchSession');
    const stale = client.loadSession();
    const completing = client.completeRedirect(backend.callbackUrl({ email: 'grace@gmail.example' }));
    release();
    await Promise.all([stale, completing]);
    expect(client.getState().session?.email).toBe('grace@gmail.example');
  });

  it('a failure leaves whoever was signed in signed in', async () => {
    const { backend, client } = setup();
    await client.signIn({ username: ADA.email, password: ADA.password });
    await client.signInWithRedirect({ provider: 'Google' });
    expect(await client.completeRedirect(backend.callbackUrl({ error: 'access_denied' }))).toMatchObject({ status: 'failed', error: { code: 'FederatedSignInCancelled' } });
    expect(client.getState().session?.email).toBe(ADA.email);
  });

  it('never links: Google with a password account\'s email is refused, and that account is untouched', async () => {
    const { backend, client } = setup();
    await client.signInWithRedirect({ provider: 'Google' });
    expect(await client.completeRedirect(backend.callbackUrl({ email: 'ADA@example.com' }))).toMatchObject({ status: 'failed', error: { code: 'EmailInUse' } });
    expect(backend.users).toHaveLength(1);
    expect((await client.loadSession()).status).toBe('anonymous');
  });

  it('refuses a Google account whose email Google has not verified', async () => {
    const { backend, client } = setup();
    await client.signInWithRedirect({ provider: 'Google' });
    expect(await client.completeRedirect(backend.callbackUrl({ email: 'new@example.com', emailVerified: false }))).toMatchObject({ status: 'failed', error: { code: 'EmailNotVerified' } });
  });

  it('a password sign-up with a Google account\'s email is refused the same way, and a password sign-in finds no account', async () => {
    const { backend, client } = setup();
    await client.signInWithRedirect({ provider: 'Google' });
    await client.completeRedirect(backend.callbackUrl({ email: 'grace@gmail.example' }));
    await client.signOut();
    await expect(client.signUp({ username: 'grace@gmail.example', password: 'Other-Pw-123!' })).rejects.toMatchObject({ code: 'EmailInUse' });
    await expect(client.signIn({ username: 'grace@gmail.example', password: '' })).rejects.toMatchObject({ code: 'NotAuthorizedException' });
    // A reset asked for a Google-only account sends nothing and says nothing different.
    expect(await client.resetPassword({ username: 'grace@gmail.example' })).toEqual({ medium: 'EMAIL' });
    expect(backend.sentCodes).toEqual([]);
  });

  it('the same Google account signs in again as the same user', async () => {
    const { backend, client } = setup();
    await client.signInWithRedirect({ provider: 'Google' });
    await client.completeRedirect(backend.callbackUrl({ email: 'grace@gmail.example' }));
    const first = client.getState().session?.userId;
    await client.signOut();
    await client.signInWithRedirect({ provider: 'Google' });
    await client.completeRedirect(backend.callbackUrl({ email: 'grace@gmail.example' }));
    expect(client.getState().session?.userId).toBe(first);
    expect(backend.users).toHaveLength(2);
  });
});
