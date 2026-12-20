/** Every sentence the forms show, in English. Pass a form's `labels` prop to change or translate any of them. `{n}`, `{email}` and `{provider}` are filled in. */
export const DEFAULT_LABELS = {
  email: 'Email',
  password: 'Password',
  newPassword: 'New password',
  confirmPassword: 'Confirm password',
  code: 'Code',
  showPassword: 'Show',
  hidePassword: 'Hide',

  emailRequired: 'Enter your email.',
  emailInvalid: 'Enter a valid email address.',
  passwordRequired: 'Enter your password.',
  passwordInvalid: 'Choose a password that meets every rule.',
  confirmPasswordRequired: 'Enter the password again.',
  passwordMismatch: 'The two passwords do not match.',
  codeRequired: 'Enter the code from the email.',

  ruleMinLength: 'At least {n} characters',
  ruleLowercase: 'A lowercase letter',
  ruleUppercase: 'An uppercase letter',
  ruleDigit: 'A number',
  ruleSymbol: 'A special character',
  ruleMet: 'Met:',
  ruleUnmet: 'Not met:',

  continueWith: 'Continue with {provider}',
  providerLeaving: 'Opening {provider}…',
  or: 'or',

  signInTitle: 'Sign in',
  signInSubmit: 'Sign in',
  signInSubmitting: 'Signing in…',
  signInConfirmFirst: 'Confirm your account first: check your email for the confirmation message.',
  signInResetFirst: 'Your password must be reset before you can sign in.',
  signInUnsupported: 'This account needs a sign-in step this app does not support yet.',

  signUpTitle: 'Create your account',
  signUpSubmit: 'Sign up',
  signUpSubmitting: 'Creating your account…',
  signUpDone: 'Check your email to confirm your account. Look in your spam folder if it is not in your inbox.',

  confirmTitle: 'Confirm your account',
  confirmDescription: 'Enter the code we emailed you.',
  confirmSubmit: 'Confirm',
  confirmSubmitting: 'Confirming…',
  confirmDone: 'Your account is confirmed. You can sign in now.',
  resend: 'Send a new code',
  resending: 'Sending…',
  resent: 'We sent a new code.',

  forgotTitle: 'Reset your password',
  forgotDescription: 'Enter your email and we will send you a code.',
  forgotSubmit: 'Send code',
  forgotSubmitting: 'Sending…',
  forgotDone: 'If an account exists for {email}, a reset code is on its way.',

  resetTitle: 'Choose a new password',
  resetSubmit: 'Set new password',
  resetSubmitting: 'Saving…',
  resetDone: 'Your password is changed. You can sign in now.',
} as const;

export type Labels = { [K in keyof typeof DEFAULT_LABELS]: string };

export const withLabels = (overrides?: Partial<Labels>): Labels => ({ ...DEFAULT_LABELS, ...overrides });

export const fill = (template: string, values: Record<string, string | number>): string =>
  template.replace(/\{(\w+)\}/g, (match, key: string) => (key in values ? String(values[key]) : match));
