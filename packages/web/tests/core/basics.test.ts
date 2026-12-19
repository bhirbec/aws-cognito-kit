import { describe, expect, it, vi } from 'vitest';

import {
  AuthError,
  DEFAULT_PASSWORD_POLICY,
  checkPassword,
  decodePayload,
  describeError,
  isSessionEnded,
  looksLikeEmail,
  passwordProblems,
  refreshOnWake,
  toAuthError,
} from '../../src/core/index.js';
import { fakeJwt } from '../../src/testing/index.js';

describe('password rules', () => {
  it('reports each rule the default policy turns on', () => {
    expect(passwordProblems('Correct-Horse-1')).toEqual([]);
    expect(passwordProblems('')).toEqual(['minLength', 'lowercase', 'uppercase', 'digit', 'symbol']);
    expect(passwordProblems('Sh0rt-a')).toEqual(['minLength']);
    expect(passwordProblems('correct-horse-1')).toEqual(['uppercase']);
    expect(passwordProblems('CORRECT-HORSE-1')).toEqual(['lowercase']);
    expect(passwordProblems('Correct-Horse')).toEqual(['digit']);
    expect(passwordProblems('CorrectHorse1')).toEqual(['symbol']);
  });

  // The list on "Adding user pool password requirements" in the Cognito developer guide.
  it.each([...'^$*.[]{}()?"!@#%&/\\,><\':;|_~`=+-'])('accepts %s as a special character, as Cognito does', (symbol) => {
    expect(passwordProblems(`Abcdefg1${symbol}`)).toEqual([]);
  });

  it('counts a space as special only inside the password', () => {
    expect(passwordProblems('Abc defg1')).toEqual([]);
    expect(passwordProblems(' Abcdefg1')).toEqual(['symbol']);
    expect(passwordProblems('Abcdefg1 ')).toEqual(['symbol']);
  });

  it('checks only what the policy asks for', () => {
    const policy = { ...DEFAULT_PASSWORD_POLICY, minLength: 12, requireSymbols: false, requireUppercase: false };
    expect(checkPassword('abcdefghijk1', policy)).toEqual([
      { rule: 'minLength', ok: true },
      { rule: 'lowercase', ok: true },
      { rule: 'digit', ok: true },
    ]);
  });
});

describe('looksLikeEmail', () => {
  it.each(['ada@example.com', ' ada@example.co.uk ', 'a.b+c@d.io'])('accepts %s', (v) => expect(looksLikeEmail(v)).toBe(true));
  it.each(['', 'ada', 'ada@', 'ada@example', '@example.com', 'a da@example.com'])('rejects %j', (v) => expect(looksLikeEmail(v)).toBe(false));
});

describe('errors', () => {
  it('keeps a Cognito code whether it arrives as `code` (version 6) or as `name` (version 10)', () => {
    expect(toAuthError(Object.assign(new Error('x'), { code: 'NotAuthorizedException' })).code).toBe('NotAuthorizedException');
    expect(toAuthError(Object.assign(new Error('x'), { name: 'CodeMismatchException' })).code).toBe('CodeMismatchException');
    expect(toAuthError(new TypeError('Failed to fetch')).code).toBe('TypeError');
    expect(toAuthError(new Error('plain')).code).toBe('Unknown');
    expect(toAuthError('text')).toMatchObject({ code: 'Unknown', message: 'text' });
    const original = new AuthError('X', 'y');
    expect(toAuthError(original)).toBe(original);
  });

  it('only Cognito saying the identity is gone ends a session', () => {
    expect(isSessionEnded(new AuthError('NotAuthorizedException', ''))).toBe(true);
    expect(isSessionEnded(new AuthError('NetworkError', ''))).toBe(false);
    expect(isSessionEnded(new AuthError('Unknown', ''))).toBe(false);
  });

  it('describes a failure without saying which emails have an account', () => {
    const wrongPassword = describeError(new AuthError('NotAuthorizedException', 'Incorrect username or password.'));
    expect(describeError(new AuthError('UserNotFoundException', 'User does not exist.'))).toBe(wrongPassword);
    expect(describeError(new AuthError('InvalidPasswordException', 'Password did not conform with policy'))).toBe('Password did not conform with policy');
    expect(describeError(new AuthError('NetworkError', 'x'))).toMatch(/connection/);
    expect(describeError(new AuthError('NetworkError', 'x'), { NetworkError: 'Hors ligne.' })).toBe('Hors ligne.');
  });
});

describe('decodePayload', () => {
  it('reads claims, including non-ASCII ones', () => {
    expect(decodePayload(fakeJwt({ sub: 'u1', name: 'Zoë 猫' }))).toEqual({ sub: 'u1', name: 'Zoë 猫' });
  });
  it.each(['', 'abc', 'a.b.c', `x.${btoa('[1]')}.y`, `x.${btoa('"str"')}.y`])('refuses %j', (token) => {
    expect(() => decodePayload(token)).toThrowError(expect.objectContaining({ code: 'InvalidTokenException' }));
  });
});

describe('refreshOnWake', () => {
  const target = () => {
    const doc = Object.assign(new EventTarget(), { visibilityState: 'visible' as DocumentVisibilityState });
    return { document: doc, window: new EventTarget() as unknown as Window };
  };

  it('re-checks when the tab becomes visible, gains focus or comes back online, but not while hidden', () => {
    const client = { loadSession: vi.fn().mockResolvedValue({ status: 'anonymous' }) };
    const env = target();
    const stop = refreshOnWake(client, env);

    env.document.dispatchEvent(new Event('visibilitychange'));
    env.window.dispatchEvent(new Event('focus'));
    env.window.dispatchEvent(new Event('online'));
    expect(client.loadSession).toHaveBeenCalledTimes(3);

    env.document.visibilityState = 'hidden';
    env.document.dispatchEvent(new Event('visibilitychange'));
    env.window.dispatchEvent(new Event('online'));
    expect(client.loadSession).toHaveBeenCalledTimes(3);

    env.document.visibilityState = 'visible';
    stop();
    env.document.dispatchEvent(new Event('visibilitychange'));
    env.window.dispatchEvent(new Event('focus'));
    env.window.dispatchEvent(new Event('online'));
    expect(client.loadSession).toHaveBeenCalledTimes(3);
  });
});
