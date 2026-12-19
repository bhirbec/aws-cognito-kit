import * as path from 'node:path';
import { describe, expect, it, vi } from 'vitest';

type User = { Username: string; UserStatus: string };
type Event = { triggerSource: string; userPoolId: string; userName: string; request: { userAttributes: Record<string, string> } };
type Check = (event: Event, listUsers: (pool: string, email: string) => Promise<User[]>) => Promise<Event>;

/* The trigger's own code with ListUsers replaced by a stand-in list: no Cognito is called. Events
   are shaped like the PreSignUp events in Cognito's developer guide. */
const load = async () =>
  (await import(path.join(__dirname, '..', 'lambda', 'sign-up-check', 'index.mjs'))) as {
    check: Check;
    EMAIL_IN_USE: string;
    EMAIL_NOT_VERIFIED: string;
  };

const POOL = 'us-east-1_EXAMPLE';
const google = (attributes: Record<string, string>, userName = 'google_100000000000000000001'): Event => ({
  triggerSource: 'PreSignUp_ExternalProvider',
  userPoolId: POOL,
  userName,
  request: { userAttributes: attributes },
});
const password = (email: string): Event => ({
  triggerSource: 'PreSignUp_SignUp',
  userPoolId: POOL,
  userName: 'a1b2c3d4-0000-4000-8000-000000000001',
  request: { userAttributes: { email } },
});
const users = (...list: User[]) => vi.fn(async () => list);

describe('a first sign-in through Google', () => {
  it('goes through for a verified email no account has', async () => {
    const { check } = await load();
    const listUsers = users();
    const event = google({ email: 'ada@example.com', email_verified: 'true' });
    await expect(check(event, listUsers)).resolves.toBe(event);
    expect(listUsers).toHaveBeenCalledWith(POOL, 'ada@example.com');
  });

  it.each<Record<string, string>>([{ email_verified: 'false' }, {}, { email_verified: 'True ' }])('is refused when Google has not verified the email (%o)', async (extra) => {
    const { check, EMAIL_NOT_VERIFIED } = await load();
    const listUsers = users();
    await expect(check(google({ email: 'ada@example.com', ...extra }), listUsers)).rejects.toThrow(EMAIL_NOT_VERIFIED);
    expect(listUsers).not.toHaveBeenCalled();
  });

  it('is refused with no email at all', async () => {
    const { check, EMAIL_NOT_VERIFIED } = await load();
    await expect(check(google({ email_verified: 'true' }), users())).rejects.toThrow(EMAIL_NOT_VERIFIED);
  });

  it.each(['CONFIRMED', 'RESET_REQUIRED', 'FORCE_CHANGE_PASSWORD', 'EXTERNAL_PROVIDER'])(
    'is refused, never linked, when an account with status %s has the email',
    async (status) => {
      const { check, EMAIL_IN_USE } = await load();
      const listUsers = users({ Username: 'b2c3d4e5-0000-4000-8000-000000000002', UserStatus: status });
      await expect(check(google({ email: 'ada@example.com', email_verified: 'true' }), listUsers)).rejects.toThrow(EMAIL_IN_USE);
    },
  );

  it('is not kept out by an unconfirmed password sign-up, which proved nothing about the email', async () => {
    const { check } = await load();
    const listUsers = users({ Username: 'b2c3d4e5-0000-4000-8000-000000000002', UserStatus: 'UNCONFIRMED' });
    const event = google({ email: 'ada@example.com', email_verified: 'true' });
    await expect(check(event, listUsers)).resolves.toBe(event);
  });

  it('does not count the identity signing in as someone else', async () => {
    const { check } = await load();
    const event = google({ email: 'ada@example.com', email_verified: 'true' });
    await expect(check(event, users({ Username: event.userName, UserStatus: 'EXTERNAL_PROVIDER' }))).resolves.toBe(event);
  });
});

describe('a password sign-up', () => {
  it('is refused when a Google account has the email', async () => {
    const { check, EMAIL_IN_USE } = await load();
    const listUsers = users({ Username: 'google_100000000000000000001', UserStatus: 'EXTERNAL_PROVIDER' });
    await expect(check(password('ada@example.com'), listUsers)).rejects.toThrow(EMAIL_IN_USE);
  });

  it('goes through otherwise, leaving a password duplicate to Cognito', async () => {
    const { check } = await load();
    const event = password('ada@example.com');
    await expect(check(event, users({ Username: 'x', UserStatus: 'UNCONFIRMED' }))).resolves.toBe(event);
  });
});

describe('anything else', () => {
  it('PreSignUp_AdminCreateUser is left alone, without a lookup', async () => {
    const { check } = await load();
    const listUsers = users({ Username: 'google_1', UserStatus: 'EXTERNAL_PROVIDER' });
    const event = { ...password('ada@example.com'), triggerSource: 'PreSignUp_AdminCreateUser' };
    await expect(check(event, listUsers)).resolves.toBe(event);
    expect(listUsers).not.toHaveBeenCalled();
  });

  it('a failed lookup fails the sign-up rather than letting a duplicate through', async () => {
    const { check } = await load();
    const listUsers = vi.fn(async () => {
      throw new Error('TooManyRequestsException');
    });
    await expect(check(google({ email: 'ada@example.com', email_verified: 'true' }), listUsers)).rejects.toThrow('TooManyRequestsException');
  });
});
