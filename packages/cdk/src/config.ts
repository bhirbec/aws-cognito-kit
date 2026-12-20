import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

import type { AuthConfig } from './cognito-auth';

/* One source for the ids an app needs. The stack publishes them as a single output, and this
   turns that output into whatever each consumer reads (JSON, or lines of an env file), so nobody
   copies a pool id by hand. */

export type StackOutputs = Record<string, string>;

/**
 * The outputs of one stack, from either JSON shape the AWS tools produce: `cdk deploy
 * --outputs-file` (`{ stack: { key: value } }`) or `aws cloudformation describe-stacks`.
 */
export function readOutputs(json: unknown, stackName?: string): StackOutputs {
  const doc = json as { Stacks?: { StackName?: string; Outputs?: { OutputKey: string; OutputValue: string }[] }[] };
  if (Array.isArray(doc?.Stacks)) {
    const stack = stackName ? doc.Stacks.find((s) => s.StackName === stackName) : only(doc.Stacks, 'stack', stackName);
    if (!stack) throw new Error(`No stack named ${stackName} in the describe-stacks output.`);
    return Object.fromEntries((stack.Outputs ?? []).map((o) => [o.OutputKey, o.OutputValue]));
  }
  if (json === null || typeof json !== 'object') throw new Error('Expected the JSON of cdk --outputs-file or of describe-stacks.');
  const stacks = json as Record<string, StackOutputs>;
  if (stackName) {
    if (!stacks[stackName]) throw new Error(`No stack named ${stackName} in the outputs file (it has ${Object.keys(stacks).join(', ') || 'none'}).`);
    return stacks[stackName];
  }
  return only(Object.values(stacks), 'stack', stackName);
}

const only = <T>(items: T[], what: string, named?: string): T => {
  if (items.length !== 1) throw new Error(`Found ${items.length} ${what}s${named ? ` named ${named}` : ''}: say which with --stack.`);
  return items[0];
};

/** The config the `CognitoAuth` construct published among `outputs`. */
export function findAuthConfig(outputs: StackOutputs): AuthConfig {
  const found: AuthConfig[] = [];
  for (const value of Object.values(outputs)) {
    try {
      const parsed = JSON.parse(value) as Partial<AuthConfig>;
      if (parsed && typeof parsed.userPoolId === 'string' && typeof parsed.userPoolClientId === 'string') {
        found.push(parsed as AuthConfig);
      }
    } catch {
      // Not JSON: some other output.
    }
  }
  if (found.length === 0) {
    throw new Error(
      'No aws-cognito-kit config among the stack outputs. Deploy the stack with the CognitoAuth construct, ' +
        'or name raw outputs with --env KEY=output:<OutputKey>.',
    );
  }
  return only(found, 'auth config');
}

/**
 * `KEY=value` lines. Each entry is `KEY=<field>`, where the field is one of the config's
 * (`region`, `userPoolId`, `userPoolClientId`, `issuer`, `jwksUri`, and `oauth.domain` with
 * hosted sign-in) or `output:<OutputKey>` for
 * any output of the stack, which is how a stack deployed before the construct is read.
 */
export function renderEnv(entries: string[], outputs: StackOutputs): string[] {
  let config: AuthConfig | undefined;
  return entries.map((entry) => {
    const [key, field] = split(entry);
    if (field.startsWith('output:')) {
      const name = field.slice('output:'.length);
      if (!(name in outputs)) throw new Error(`The stack has no output ${name} (it has ${Object.keys(outputs).join(', ') || 'none'}).`);
      return `${key}=${outputs[name]}`;
    }
    config ??= findAuthConfig(outputs);
    const value = field.split('.').reduce<unknown>((at, key) => (at as Record<string, unknown> | undefined)?.[key], config);
    if (typeof value !== 'string') throw new Error(`--env ${entry}: ${field} is not a field of the auth config.`);
    return `${key}=${value}`;
  });
}

const split = (entry: string): [string, string] => {
  const at = entry.indexOf('=');
  if (at <= 0 || at === entry.length - 1 || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(entry.slice(0, at))) {
    throw new Error(`--env takes KEY=field, got ${entry}`);
  }
  return [entry.slice(0, at), entry.slice(at + 1)];
};

/** `existing` env-file text with `lines` set: a key already there is replaced in place, a new one appended, everything else kept. */
export function mergeEnv(existing: string, lines: string[]): string {
  const pending = new Map(lines.map((line) => [line.slice(0, line.indexOf('=')), line]));
  const kept = existing.split('\n').map((line) => {
    const key = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line)?.[1];
    if (!key || !pending.has(key)) return line;
    const replacement = pending.get(key)!;
    pending.delete(key);
    return replacement;
  });
  if (pending.size === 0) return kept.join('\n');
  while (kept.length && kept[kept.length - 1] === '') kept.pop();
  return [...kept, ...pending.values(), ''].join('\n');
}

const USAGE = `aws-cognito-kit-config: the auth config a CognitoAuth stack published, in the shape each app reads.

  aws-cognito-kit-config --stack <name> [--profile <p>] [--region <r>]     ask CloudFormation (needs the AWS CLI)
  aws-cognito-kit-config --from <file|-> [--stack <name>]                  read cdk --outputs-file or describe-stacks JSON

With nothing else, prints the config as JSON. To write env files instead:

  --env KEY=<field>      a line KEY=value; fields: region, userPoolId, userPoolClientId, issuer, jwksUri,
                         oauth.domain, or output:<OutputKey> for any output of the stack. Repeatable.
  --merge <file>         set those lines in this env file, keeping its other lines. Repeatable.
`;

/** The command line. Returns the process exit code. */
export function main(argv: string[], io: { stdin?: string; write: (text: string) => void; error: (text: string) => void }): number {
  const options = { stack: '', from: '', profile: '', region: '', env: [] as string[], merge: [] as string[] };
  try {
    for (let i = 0; i < argv.length; i++) {
      const flag = argv[i];
      if (flag === '--help' || flag === '-h') {
        io.write(USAGE);
        return 0;
      }
      const name = flag.replace(/^--/, '') as keyof typeof options;
      if (!flag.startsWith('--') || !(name in options)) throw new Error(`Unknown argument ${flag}`);
      const value = argv[++i];
      if (value === undefined) throw new Error(`${flag} needs a value`);
      const current = options[name];
      if (Array.isArray(current)) current.push(value);
      else (options as Record<string, unknown>)[name] = value;
    }
    if (!options.from && !options.stack) throw new Error('Say where to read from: --stack <name> or --from <file>.');
    if (options.merge.length && !options.env.length) throw new Error('--merge needs at least one --env KEY=field.');

    const outputs = readOutputs(JSON.parse(source(options, io.stdin)), options.stack || undefined);
    if (!options.env.length) {
      io.write(`${JSON.stringify(findAuthConfig(outputs), null, 2)}\n`);
      return 0;
    }
    const lines = renderEnv(options.env, outputs);
    if (!options.merge.length) {
      io.write(`${lines.join('\n')}\n`);
      return 0;
    }
    for (const file of options.merge) {
      writeFileSync(file, mergeEnv(existsSync(file) ? readFileSync(file, 'utf8') : '', lines));
      io.error(`${file}: set ${lines.map((l) => l.slice(0, l.indexOf('='))).join(', ')}\n`);
    }
    return 0;
  } catch (error) {
    io.error(`aws-cognito-kit-config: ${(error as Error).message}\n`);
    return 1;
  }
}

const source = (options: { from: string; stack: string; profile: string; region: string }, stdin?: string): string => {
  if (options.from === '-') return stdin ?? readFileSync(0, 'utf8');
  if (options.from) return readFileSync(options.from, 'utf8');
  // Arguments are passed as a list: nothing here goes through a shell.
  const args = ['cloudformation', 'describe-stacks', '--stack-name', options.stack, '--output', 'json'];
  if (options.profile) args.push('--profile', options.profile);
  if (options.region) args.push('--region', options.region);
  return execFileSync('aws', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
};
