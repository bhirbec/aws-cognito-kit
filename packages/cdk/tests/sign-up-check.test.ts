import * as path from 'node:path';
import { describe, expect, it, vi } from 'vitest';

type User = { Username: string; UserStatus: string };
type Event = { triggerSource: string; userPoolId: string; userName: string; request: { userAttributes: Record<string, string> } };
type Deps = {
  listUsersByEmail: (pool: string, email: string) => Promise<User[]>;
  spendPermit: (table: string, username: string, email: string, now: number) => Promise<boolean>;
  link: (pool: string, username: string, provider: string, subject: string) => Promise<void>;
};
type Check = (event: Event, deps: Deps, env?: Record<string, string | undefined>, now?: () => number) => Promise<Event>;

/* The trigger's own code with Cognito and DynamoDB replaced by stand-ins: no AWS is called. Events
   are shaped like the PreSignUp events in Cognito's developer guide. */
const load = async () =>
  (await import(path.join(__dirname, '..', 'lambda', 'sign-up-check', 'index.mjs'))) as {
    check: Check;
    EMAIL_IN_USE: string;
    EMAIL_NOT_VERIFIED: string;
    LINK_REQUIRED: string;
    LINKED: string;
    LINK_FAILED: string;
  };

const POOL = 'us-east-1_EXAMPLE';
const OWNER = { Username: 'a1b2c3d4-0000-4000-8000-000000000001', UserStatus: 'CONFIRMED' };
const LINKING = { LINK_INTENTS_TABLE: 'link-intents' };
const google = (attributes: Record<string, string>, userName = 'google_100000000000000000001'): Event => ({
  triggerSource: 'PreSignUp_ExternalProvider',
  userPoolId: POOL,
  userName,
  request: { userAttributes: attributes },
});
const password = (email: string): Event => ({
  triggerSource: 'PreSignUp_SignUp',
  userPoolId: POOL,
  userName: 'b2c3d4e5-0000-4000-8000-000000000002',
  request: { userAttributes: { email } },
});
const deps = (users: User[] = [], permit = false) => ({
  listUsersByEmail: vi.fn(async () => users),
  spendPermit: vi.fn(async () => permit),
  link: vi.fn(async () => undefined),
});
const verified = { email: 'ada@example.com', email_verified: 'true' };

describe('a first sign-in through Google', () => {
  it('goes through for a verified email no account has', async () => {
    const { check } = await load();
    const d = deps();
    const event = google(verified);
    await expect(check(event, d, LINKING)).resolves.toBe(event);
    expect(d.listUsersByEmail).toHaveBeenCalledWith(POOL, 'ada@example.com');
    expect(d.link).not.toHaveBeenCalled();
  });

  it.each<Record<string, string>>([{ email_verified: 'false' }, {}, { email_verified: 'True ' }])('is refused when Google has not verified the email (%o)', async (extra) => {
    const { check, EMAIL_NOT_VERIFIED } = await load();
    const d = deps([OWNER], true);
    await expect(check(google({ email: 'ada@example.com', ...extra }), d, LINKING)).rejects.toThrow(EMAIL_NOT_VERIFIED);
    expect(d.listUsersByEmail).not.toHaveBeenCalled();
    expect(d.link).not.toHaveBeenCalled();
  });

  it('is refused with no email at all', async () => {
    const { check, EMAIL_NOT_VERIFIED } = await load();
    await expect(check(google({ email_verified: 'true' }), deps(), LINKING)).rejects.toThrow(EMAIL_NOT_VERIFIED);
  });

  it('is not kept out by an unconfirmed password sign-up, which proved nothing about the email', async () => {
    const { check } = await load();
    const event = google(verified);
    await expect(check(event, deps([{ ...OWNER, UserStatus: 'UNCONFIRMED' }]), LINKING)).resolves.toBe(event);
  });

  it('does not count the identity signing in as someone else', async () => {
    const { check } = await load();
    const event = google(verified);
    await expect(check(event, deps([{ Username: event.userName, UserStatus: 'EXTERNAL_PROVIDER' }]), LINKING)).resolves.toBe(event);
  });

  it('is refused when another provider identity has the email: those are never linked', async () => {
    const { check, EMAIL_IN_USE } = await load();
    const d = deps([{ Username: 'google_2', UserStatus: 'EXTERNAL_PROVIDER' }], true);
    await expect(check(google(verified), d, LINKING)).rejects.toThrow(EMAIL_IN_USE);
    expect(d.spendPermit).not.toHaveBeenCalled();
  });
});

describe('a password account with the email, without linking (duplicateEmail refuse)', () => {
  it.each(['CONFIRMED', 'RESET_REQUIRED', 'FORCE_CHANGE_PASSWORD'])('status %s: refused, never linked', async (status) => {
    const { check, EMAIL_IN_USE } = await load();
    const d = deps([{ ...OWNER, UserStatus: status }], true);
    await expect(check(google(verified), d, {})).rejects.toThrow(EMAIL_IN_USE);
    expect(d.spendPermit).not.toHaveBeenCalled();
    expect(d.link).not.toHaveBeenCalled();
  });
});

describe('a password account with the email, with linking (duplicateEmail linkWithPassword)', () => {
  it('without a permit: refused with LINK_REQUIRED, the email alone links nothing', async () => {
    const { check, LINK_REQUIRED } = await load();
    const d = deps([OWNER], false);
    await expect(check(google(verified), d, LINKING, () => 1_800_000_000_000)).rejects.toThrow(LINK_REQUIRED);
    expect(d.spendPermit).toHaveBeenCalledWith('link-intents', OWNER.Username, 'ada@example.com', 1_800_000_000);
    expect(d.link).not.toHaveBeenCalled();
  });

  it('with its owner\'s permit: spends it, links that Google subject to that account, and makes the browser come back once more', async () => {
    const { check, LINKED } = await load();
    const d = deps([OWNER], true);
    await expect(check(google(verified, 'google_100000000000000000001'), d, LINKING)).rejects.toThrow(LINKED);
    expect(d.link).toHaveBeenCalledExactlyOnceWith(POOL, OWNER.Username, 'Google', '100000000000000000001');
  });

  it('a link Cognito refuses is LINK_FAILED, and leaves no account behind', async () => {
    const { check, LINK_FAILED } = await load();
    const d = deps([OWNER], true);
    d.link.mockRejectedValueOnce(Object.assign(new Error('x'), { name: 'AliasExistsException' }));
    await expect(check(google(verified), d, LINKING)).rejects.toThrow(LINK_FAILED);
  });

  it('a provider it cannot link is refused rather than linked under a guessed name', async () => {
    const { check, EMAIL_IN_USE } = await load();
    const d = deps([OWNER], true);
    await expect(check(google(verified, 'facebook_1'), d, LINKING)).rejects.toThrow(EMAIL_IN_USE);
    expect(d.spendPermit).not.toHaveBeenCalled();
  });

  it('two sign-ins racing for one permit: the first links, the second is told to link again', async () => {
    const { check, LINKED, LINK_REQUIRED } = await load();
    let permits = 1;
    const d = { ...deps([OWNER]), spendPermit: vi.fn(async () => permits-- > 0) };
    const results = await Promise.allSettled([check(google(verified), d, LINKING), check(google(verified, 'google_2'), d, LINKING)]);
    expect(results.map((r) => (r as PromiseRejectedResult).reason.message).sort()).toEqual([LINKED, LINK_REQUIRED].sort());
    expect(d.link).toHaveBeenCalledTimes(1);
  });

  it('a password sign-up is untouched by linking', async () => {
    const { check } = await load();
    const event = password('ada@example.com');
    const d = deps([{ ...OWNER, UserStatus: 'UNCONFIRMED' }], true);
    await expect(check(event, d, LINKING)).resolves.toBe(event);
    expect(d.spendPermit).not.toHaveBeenCalled();
  });
});

describe('a password sign-up', () => {
  it('is refused when a Google account has the email', async () => {
    const { check, EMAIL_IN_USE } = await load();
    await expect(check(password('ada@example.com'), deps([{ Username: 'google_1', UserStatus: 'EXTERNAL_PROVIDER' }]), LINKING)).rejects.toThrow(EMAIL_IN_USE);
  });

  it('goes through otherwise, leaving a password duplicate to Cognito', async () => {
    const { check } = await load();
    const event = password('ada@example.com');
    await expect(check(event, deps([{ Username: 'x', UserStatus: 'UNCONFIRMED' }]), {})).resolves.toBe(event);
  });
});

describe('anything else', () => {
  it('PreSignUp_AdminCreateUser is left alone, without a lookup', async () => {
    const { check } = await load();
    const d = deps([{ Username: 'google_1', UserStatus: 'EXTERNAL_PROVIDER' }]);
    const event = { ...password('ada@example.com'), triggerSource: 'PreSignUp_AdminCreateUser' };
    await expect(check(event, d, LINKING)).resolves.toBe(event);
    expect(d.listUsersByEmail).not.toHaveBeenCalled();
  });

  it('a failed lookup fails the sign-up rather than letting a duplicate through', async () => {
    const { check } = await load();
    const d = deps();
    d.listUsersByEmail.mockRejectedValueOnce(new Error('TooManyRequestsException'));
    await expect(check(google(verified), d, LINKING)).rejects.toThrow('TooManyRequestsException');
  });
});
