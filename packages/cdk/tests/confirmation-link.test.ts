import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

type Event = {
  triggerSource: string;
  userName: string;
  request: { codeParameter: string };
  response: { emailSubject?: string; emailMessage?: string; smsMessage?: string };
};

/* The trigger's own code, run as Lambda would run it. Cognito is not involved: the events are
   shaped like the ones in its developer guide. */
const load = async (): Promise<(event: Event) => Promise<Event>> => {
  const file = path.join(__dirname, '..', 'lambda', 'confirmation-link', 'index.mjs');
  return ((await import(file)) as { handler: (event: Event) => Promise<Event> }).handler;
};

const event = (triggerSource: string, userName = 'a1b2c3d4-0000-4000-8000-000000000001'): Event => ({
  triggerSource,
  userName,
  request: { codeParameter: '{####}' },
  response: {},
});

const saved = { ...process.env };

beforeEach(() => {
  Object.assign(process.env, {
    CONFIRM_URL: 'https://app.example.com/confirm',
    EMAIL_SUBJECT: 'Confirm your account',
    EMAIL_HTML: '<p><a href="{{link}}">Confirm</a></p><p>Or paste: {{link}}</p>',
    CODE_PARAMETER: 'confirmation_code',
    USERNAME_PARAMETER: 'user_name',
  });
});

afterEach(() => {
  process.env = { ...saved };
});

describe('the confirmation-link trigger', () => {
  it.each(['CustomMessage_SignUp', 'CustomMessage_ResendCode'])('%s gets the subject and a link carrying the code placeholder', async (source) => {
    const handler = await load();
    const out = await handler(event(source));
    expect(out.response.emailSubject).toBe('Confirm your account');
    const link = 'https://app.example.com/confirm?confirmation_code={####}&amp;user_name=a1b2c3d4-0000-4000-8000-000000000001';
    expect(out.response.emailMessage).toBe(`<p><a href="${link}">Confirm</a></p><p>Or paste: ${link}</p>`);
  });

  it.each([
    'CustomMessage_ForgotPassword',
    'CustomMessage_AdminCreateUser',
    'CustomMessage_UpdateUserAttribute',
    'CustomMessage_VerifyUserAttribute',
    'CustomMessage_Authentication',
  ])('%s is left exactly as Cognito wrote it', async (source) => {
    const handler = await load();
    const input = event(source);
    const out = await handler(input);
    expect(out).toBe(input);
    expect(out.response).toEqual({});
  });

  it('encodes a username that is an email address, and keeps the code placeholder literal', async () => {
    const handler = await load();
    const out = await handler(event('CustomMessage_SignUp', 'ada+test@example.com'));
    expect(out.response.emailMessage).toContain('user_name=ada%2Btest%40example.com');
    expect(out.response.emailMessage).toContain('confirmation_code={####}');
  });

  it('extends a confirm URL that already has a query, and uses the configured parameter names', async () => {
    process.env.CONFIRM_URL = 'https://app.example.com/confirm?lang=fr';
    process.env.CODE_PARAMETER = 'code';
    process.env.USERNAME_PARAMETER = 'user';
    process.env.EMAIL_HTML = '{{link}}';
    const handler = await load();
    const out = await handler(event('CustomMessage_SignUp', 'u1'));
    expect(out.response.emailMessage).toBe('https://app.example.com/confirm?lang=fr&amp;code={####}&amp;user=u1');
  });

  it('cannot be made to inject markup through the username', async () => {
    process.env.EMAIL_HTML = '<a href="{{link}}">x</a>';
    const handler = await load();
    const out = await handler(event('CustomMessage_SignUp', '"><script>alert(1)</script>'));
    expect(out.response.emailMessage).not.toMatch(/<script|">\s*</);
  });
});
