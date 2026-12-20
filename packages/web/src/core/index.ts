export { createAuthClient, decodePayload } from './client.js';
export { AuthError, describeError, isSessionEnded, toAuthError } from './errors.js';
export {
  DEFAULT_PASSWORD_POLICY,
  checkPassword,
  looksLikeEmail,
  passwordProblems,
  type PasswordPolicy,
  type PasswordRule,
} from './password.js';
export { refreshOnWake, type WakeTarget } from './wake.js';
export type {
  AuthBackend,
  AuthClient,
  AuthClientOptions,
  AuthState,
  BackendEvent,
  BackendTokens,
  CodeDelivery,
  ConfirmResetPasswordInput,
  ConfirmSignUpInput,
  RedirectResult,
  RedirectSignInInput,
  Session,
  SessionResult,
  SignInInput,
  SignInResult,
  SignUpInput,
  SignUpResult,
  TokenUse,
} from './types.js';
