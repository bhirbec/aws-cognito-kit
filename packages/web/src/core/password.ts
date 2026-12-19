/** The password rules of a user pool. Mirrors `AWS::Cognito::UserPool` `PasswordPolicy`. */
export interface PasswordPolicy {
  minLength: number;
  requireLowercase: boolean;
  requireUppercase: boolean;
  requireDigits: boolean;
  requireSymbols: boolean;
}

/** The policy a pool gets from CDK and from the kit's construct when none is given. */
export const DEFAULT_PASSWORD_POLICY: PasswordPolicy = {
  minLength: 8,
  requireLowercase: true,
  requireUppercase: true,
  requireDigits: true,
  requireSymbols: true,
};

export type PasswordRule = 'minLength' | 'lowercase' | 'uppercase' | 'digit' | 'symbol';

/* Cognito's list of special characters, from "Adding user pool password requirements" in the
   Cognito developer guide. A space counts too, except at either end of the password. */
const SYMBOLS = new Set('^$*.[]{}()?-"!@#%&/\\,><\':;|_~`+= ');

const hasSymbol = (password: string): boolean => {
  for (let i = 0; i < password.length; i++) {
    const char = password[i]!;
    if (char === ' ' && (i === 0 || i === password.length - 1)) continue;
    if (SYMBOLS.has(char)) return true;
  }
  return false;
};

/** Each rule the policy turns on, and whether `password` meets it, in display order. */
export function checkPassword(
  password: string,
  policy: PasswordPolicy = DEFAULT_PASSWORD_POLICY,
): { rule: PasswordRule; ok: boolean }[] {
  const rules: { rule: PasswordRule; ok: boolean }[] = [
    { rule: 'minLength', ok: password.length >= policy.minLength },
  ];
  if (policy.requireLowercase) rules.push({ rule: 'lowercase', ok: /[a-z]/.test(password) });
  if (policy.requireUppercase) rules.push({ rule: 'uppercase', ok: /[A-Z]/.test(password) });
  if (policy.requireDigits) rules.push({ rule: 'digit', ok: /[0-9]/.test(password) });
  if (policy.requireSymbols) rules.push({ rule: 'symbol', ok: hasSymbol(password) });
  return rules;
}

/** The rules `password` breaks; empty when it is acceptable. */
export function passwordProblems(password: string, policy?: PasswordPolicy): PasswordRule[] {
  return checkPassword(password, policy)
    .filter((r) => !r.ok)
    .map((r) => r.rule);
}

/** A light shape check, to catch typos before a round trip. Cognito is the judge of real addresses. */
export function looksLikeEmail(value: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim());
}
