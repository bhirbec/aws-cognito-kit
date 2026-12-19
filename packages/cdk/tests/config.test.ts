import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';

import { findAuthConfig, mergeEnv, readOutputs, renderEnv } from '../src';
import { main } from '../src/config';

const CONFIG = {
  region: 'us-east-1',
  userPoolId: 'us-east-1_EXAMPLE',
  userPoolClientId: 'exampleclientid',
  issuer: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE',
  jwksUri: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json',
  passwordPolicy: { minLength: 8, requireLowercase: true, requireUppercase: true, requireDigits: true, requireSymbols: true },
};

// The two JSON shapes the AWS tools produce for the same stack.
const OUTPUTS_FILE = {
  auth: { AuthConfig4F2A: JSON.stringify(CONFIG), UserPoolId: 'us-east-1_EXAMPLE', Website: 'https://app.example.com' },
};
const DESCRIBE_STACKS = {
  Stacks: [
    {
      StackName: 'auth',
      Outputs: Object.entries(OUTPUTS_FILE.auth).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
    },
  ],
};

const run = (argv: string[], stdin?: string) => {
  let out = '';
  let err = '';
  const code = main(argv, { stdin, write: (t) => (out += t), error: (t) => (err += t) });
  return { code, out, err };
};

const temp = (name: string, content?: string): string => {
  const file = path.join(mkdtempSync(path.join(tmpdir(), 'ack-config-')), name);
  if (content !== undefined) writeFileSync(file, content);
  return file;
};

describe('reading stack outputs', () => {
  it('reads cdk --outputs-file and describe-stacks alike', () => {
    expect(readOutputs(OUTPUTS_FILE)).toEqual(OUTPUTS_FILE.auth);
    expect(readOutputs(DESCRIBE_STACKS)).toEqual(OUTPUTS_FILE.auth);
    expect(readOutputs(DESCRIBE_STACKS, 'auth')).toEqual(OUTPUTS_FILE.auth);
  });

  it('asks which stack when there are several, and says when the named one is missing', () => {
    const two = { ...OUTPUTS_FILE, other: { X: 'y' } };
    expect(() => readOutputs(two)).toThrow(/say which with --stack/);
    expect(readOutputs(two, 'other')).toEqual({ X: 'y' });
    expect(() => readOutputs(two, 'nope')).toThrow(/No stack named nope/);
    expect(() => readOutputs(DESCRIBE_STACKS, 'nope')).toThrow(/No stack named nope/);
    expect(() => readOutputs('text')).toThrow(/Expected the JSON/);
  });

  it('finds the kit config whatever its output is called', () => {
    expect(findAuthConfig(OUTPUTS_FILE.auth)).toEqual(CONFIG);
    expect(() => findAuthConfig({ UserPoolId: 'us-east-1_EXAMPLE' })).toThrow(/No aws-cognito-kit config/);
    expect(() => findAuthConfig({ A: JSON.stringify(CONFIG), B: JSON.stringify(CONFIG) })).toThrow(/Found 2 auth configs/);
  });
});

describe('env lines', () => {
  it('maps any key to a config field, or to a raw output of a stack that predates the construct', () => {
    expect(renderEnv(['VITE_COGNITO_POOL_ID=userPoolId', 'VITE_COGNITO_CLIENT_ID=userPoolClientId', 'AWS_DEFAULT_REGION=region'], OUTPUTS_FILE.auth))
      .toEqual(['VITE_COGNITO_POOL_ID=us-east-1_EXAMPLE', 'VITE_COGNITO_CLIENT_ID=exampleclientid', 'AWS_DEFAULT_REGION=us-east-1']);
    expect(renderEnv(['POOL=output:UserPoolId'], { UserPoolId: 'us-east-1_LEGACY' })).toEqual(['POOL=us-east-1_LEGACY']);
  });

  it('reads the hosted sign-in domain of a pool that has one, and refuses it for one that has not', () => {
    const oauth = { domain: 'https://example-app.auth.us-east-1.amazoncognito.com', providers: ['Google'] };
    expect(renderEnv(['COGNITO_DOMAIN=oauth.domain'], { Config: JSON.stringify({ ...CONFIG, oauth }) })).toEqual([`COGNITO_DOMAIN=${oauth.domain}`]);
    expect(() => renderEnv(['COGNITO_DOMAIN=oauth.domain'], OUTPUTS_FILE.auth)).toThrow(/not a field/);
    expect(() => renderEnv(['X=oauth.providers'], { Config: JSON.stringify({ ...CONFIG, oauth }) })).toThrow(/not a field/);
  });

  it('refuses an unknown field, a missing output and a malformed entry', () => {
    expect(() => renderEnv(['X=passwordPolicy'], OUTPUTS_FILE.auth)).toThrow(/not a field of the auth config/);
    expect(() => renderEnv(['X=nope'], OUTPUTS_FILE.auth)).toThrow(/not a field/);
    expect(() => renderEnv(['X=output:Nope'], OUTPUTS_FILE.auth)).toThrow(/no output Nope/);
    for (const bad of ['X', '=userPoolId', 'X=', 'has space=userPoolId', 'X;rm -rf=userPoolId']) {
      expect(() => renderEnv([bad], OUTPUTS_FILE.auth), bad).toThrow(/--env takes KEY=field/);
    }
  });

  it('merging replaces a key where it stands, appends a new one, and keeps every other line', () => {
    const existing = ['# React', 'VITE_API_URL=http://localhost:8000', 'VITE_COGNITO_POOL_ID = old', '', 'export OTHER=1', ''].join('\n');
    expect(mergeEnv(existing, ['VITE_COGNITO_POOL_ID=new', 'VITE_COGNITO_CLIENT_ID=abc'])).toBe(
      ['# React', 'VITE_API_URL=http://localhost:8000', 'VITE_COGNITO_POOL_ID=new', '', 'export OTHER=1', 'VITE_COGNITO_CLIENT_ID=abc', ''].join('\n'),
    );
    expect(mergeEnv('', ['A=1'])).toBe('A=1\n');
    expect(mergeEnv('A=1\n', ['A=1'])).toBe('A=1\n'); // idempotent
    expect(mergeEnv('#A=0\nAB=2\n', ['A=1'])).toBe('#A=0\nAB=2\nA=1\n'); // a comment or a longer key is not the key
  });
});

describe('the command line', () => {
  it('prints the config as JSON by default', () => {
    const { code, out } = run(['--from', temp('outputs.json', JSON.stringify(OUTPUTS_FILE))]);
    expect(code).toBe(0);
    expect(JSON.parse(out)).toEqual(CONFIG);
  });

  it('reads describe-stacks JSON from stdin and prints env lines', () => {
    const { code, out } = run(['--from', '-', '--stack', 'auth', '--env', 'COGNITO_ISSUER=issuer'], JSON.stringify(DESCRIBE_STACKS));
    expect(code).toBe(0);
    expect(out).toBe(`COGNITO_ISSUER=${CONFIG.issuer}\n`);
  });

  it('sets the lines in every env file named, creating one that does not exist', () => {
    const app = temp('.env', 'VITE_API_URL=http://localhost:8000\nVITE_COGNITO_POOL_ID=stale\n');
    const api = path.join(path.dirname(temp('x')), 'new.env');
    const { code, out, err } = run([
      '--from', temp('outputs.json', JSON.stringify(OUTPUTS_FILE)),
      '--env', 'VITE_COGNITO_POOL_ID=userPoolId', '--env', 'VITE_COGNITO_CLIENT_ID=userPoolClientId',
      '--merge', app, '--merge', api,
    ]);
    expect(code).toBe(0);
    expect(out).toBe('');
    expect(err).toContain('set VITE_COGNITO_POOL_ID, VITE_COGNITO_CLIENT_ID');
    expect(readFileSync(app, 'utf8')).toBe('VITE_API_URL=http://localhost:8000\nVITE_COGNITO_POOL_ID=us-east-1_EXAMPLE\nVITE_COGNITO_CLIENT_ID=exampleclientid\n');
    expect(readFileSync(api, 'utf8')).toBe('VITE_COGNITO_POOL_ID=us-east-1_EXAMPLE\nVITE_COGNITO_CLIENT_ID=exampleclientid\n');
  });

  it('fails with a sentence and a non-zero code, never a stack trace', () => {
    expect(run([])).toMatchObject({ code: 1, err: expect.stringContaining('Say where to read from') });
    expect(run(['--bogus', 'x'])).toMatchObject({ code: 1, err: expect.stringContaining('Unknown argument --bogus') });
    expect(run(['--from'])).toMatchObject({ code: 1, err: expect.stringContaining('--from needs a value') });
    expect(run(['--from', '-', '--merge', 'x.env'], '{}')).toMatchObject({ code: 1, err: expect.stringContaining('--merge needs at least one --env') });
    expect(run(['--from', '-'], 'not json')).toMatchObject({ code: 1 });
    expect(run(['--from', '/nonexistent/outputs.json'])).toMatchObject({ code: 1 });
    expect(run(['--help'])).toMatchObject({ code: 0, out: expect.stringContaining('aws-cognito-kit-config') });
  });
});
