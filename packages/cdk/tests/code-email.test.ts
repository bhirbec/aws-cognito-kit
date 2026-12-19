import { mkdtempSync, copyFileSync, writeFileSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';

type Event = { triggerSource: string; request: { codeParameter: string }; response: { emailSubject?: string; emailMessage?: string } };

/* The trigger's own code, run as Lambda would run it, beside a templates.json as the construct writes
   it. Cognito is not involved: the events are shaped like the ones in its developer guide. */
const TEMPLATES = {
  CustomMessage_SignUp: { subject: 'Confirm', html: '<p>{{code}} and again {{code}}</p>' },
  CustomMessage_ForgotPassword: { subject: 'Reset', html: '<p>Reset: {{code}}</p>' },
};
const load = async (): Promise<(event: Event) => Promise<Event>> => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'code-email-test-'));
  copyFileSync(path.join(__dirname, '..', 'lambda', 'code-email', 'index.mjs'), path.join(dir, 'index.mjs'));
  writeFileSync(path.join(dir, 'templates.json'), JSON.stringify(TEMPLATES));
  return ((await import(path.join(dir, 'index.mjs'))) as { handler: (event: Event) => Promise<Event> }).handler;
};
const event = (triggerSource: string): Event => ({ triggerSource, request: { codeParameter: '{####}' }, response: {} });

describe('the code-email trigger', () => {
  it('writes the subject and the body with every {{code}} as Cognito\'s own placeholder', async () => {
    const out = await (await load())(event('CustomMessage_SignUp'));
    expect(out.response).toEqual({ emailSubject: 'Confirm', emailMessage: '<p>{####} and again {####}</p>' });
    expect((await (await load())(event('CustomMessage_ForgotPassword'))).response).toEqual({ emailSubject: 'Reset', emailMessage: '<p>Reset: {####}</p>' });
  });

  it.each(['CustomMessage_ResendCode', 'CustomMessage_AdminCreateUser', 'CustomMessage_UpdateUserAttribute', 'CustomMessage_Authentication'])(
    '%s without a template is left exactly as Cognito wrote it',
    async (source) => {
      const input = event(source);
      const out = await (await load())(input);
      expect(out).toBe(input);
      expect(out.response).toEqual({});
    },
  );
});
