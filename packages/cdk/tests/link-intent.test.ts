import * as path from 'node:path';
import { describe, expect, it, vi } from 'vitest';

type Handle = (event: unknown, deps: unknown, env?: Record<string, string>, now?: () => number) => Promise<{ statusCode: number; body: string }>;

/* The handler's own code with Cognito and DynamoDB replaced by stand-ins. The claims are what API
   Gateway's JWT authorizer hands over once it has checked the token; no token is checked here. */
const load = async () => (await import(path.join(__dirname, '..', 'lambda', 'link-intent', 'index.mjs'))) as { handle: Handle; PERMIT_SECONDS: number };

const NOW = 1_800_000_000;
const SUB = 'a1b2c3d4-0000-4000-8000-000000000001';
const ENV = { LINK_INTENTS_TABLE: 'link-intents', USER_POOL_ID: 'us-east-1_EXAMPLE' };
const request = (claims: Record<string, unknown>) => ({ requestContext: { authorizer: { jwt: { claims } } } });
const fresh = { token_use: 'access', sub: SUB, username: SUB, auth_time: NOW - 30, client_id: 'exampleclientid' };
const deps = (status = 'CONFIRMED', attributes: Record<string, string> = { email: 'Ada@Example.com', email_verified: 'true' }) => ({
  getUser: vi.fn(async () => ({ status, attributes })),
  putPermit: vi.fn(async () => undefined),
});
const code = (out: { body: string }) => (out.body ? (JSON.parse(out.body) as { code: string }).code : undefined);

describe('POST /link-intent', () => {
  it('a password account signed in moments ago gets a ten-minute permit for its own email', async () => {
    const { handle, PERMIT_SECONDS } = await load();
    const d = deps();
    const out = await handle(request(fresh), d, ENV, () => NOW * 1000);
    expect(out.statusCode).toBe(204);
    expect(d.getUser).toHaveBeenCalledWith(ENV.USER_POOL_ID, SUB);
    expect(d.putPermit).toHaveBeenCalledWith('link-intents', { username: SUB, email: 'ada@example.com', expiresAt: NOW + PERMIT_SECONDS });
  });

  it.each([
    ['an ID token', { ...fresh, token_use: 'id' }, 401, 'NotAuthorizedException'],
    ['a provider\'s account', { ...fresh, username: 'google_1000' }, 403, 'PasswordAccountRequired'],
    ['a sign-in older than five minutes', { ...fresh, auth_time: NOW - 301 }, 403, 'ReauthenticationRequired'],
    ['no auth_time', { ...fresh, auth_time: undefined }, 403, 'ReauthenticationRequired'],
    ['no claims at all', {}, 401, 'NotAuthorizedException'],
  ])('%s gets no permit', async (_, claims, status, expected) => {
    const { handle } = await load();
    const d = deps();
    const out = await handle(request(claims), d, ENV, () => NOW * 1000);
    expect([out.statusCode, code(out)]).toEqual([status, expected]);
    expect(d.putPermit).not.toHaveBeenCalled();
  });

  it.each([
    ['an unconfirmed account', deps('UNCONFIRMED')],
    ['an unverified email', deps('CONFIRMED', { email: 'ada@example.com', email_verified: 'false' })],
  ])('%s gets no permit', async (_, d) => {
    const { handle } = await load();
    const out = await handle(request(fresh), d, ENV, () => NOW * 1000);
    expect([out.statusCode, code(out)]).toEqual([403, 'PasswordAccountRequired']);
    expect(d.putPermit).not.toHaveBeenCalled();
  });
});
