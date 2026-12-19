/** Every failure the kit reports. `code` is Cognito's error type (`NotAuthorizedException`) or the client library's own name (`NetworkError`). */
export class AuthError extends Error {
  readonly code: string;

  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'AuthError';
    this.code = code;
  }
}

/** Anything thrown, as an AuthError. A Cognito-style `code` or a specific `name` becomes the code. */
export function toAuthError(thrown: unknown): AuthError {
  if (thrown instanceof AuthError) return thrown;
  if (thrown instanceof Error) {
    const { code } = thrown as { code?: unknown };
    const named = thrown.name && thrown.name !== 'Error' ? thrown.name : 'Unknown';
    return new AuthError(typeof code === 'string' ? code : named, thrown.message, { cause: thrown });
  }
  return new AuthError('Unknown', String(thrown), { cause: thrown });
}

/* Signing someone out is the destructive answer, so only definite evidence earns it: Cognito
   itself saying the identity or its refresh token is gone. Everything else (offline, throttling,
   a 5xx, an error added next year) means "we don't know" and must leave the session alone. */
const SESSION_ENDED_CODES = new Set([
  'NotAuthorizedException',
  'UserNotFoundException',
  'UserNotConfirmedException',
  'PasswordResetRequiredException',
  'RefreshTokenReuseException',
  'TokenRevokedException',
  'UserUnAuthenticatedException',
]);

/** True when the error proves the stored session can never work again. */
export function isSessionEnded(error: AuthError): boolean {
  return SESSION_ENDED_CODES.has(error.code);
}

const MESSAGES: Record<string, string> = {
  // The same sentence for both, so the form does not reveal which emails have an account.
  NotAuthorizedException: 'Incorrect email or password.',
  UserNotFoundException: 'Incorrect email or password.',
  UserNotConfirmedException: 'Confirm your account first: check your email for the confirmation message.',
  UsernameExistsException: 'An account with this email already exists.',
  CodeMismatchException: 'That code is not right. Check it and try again.',
  ExpiredCodeException: 'That code has expired. Request a new one.',
  LimitExceededException: 'Too many attempts. Wait a few minutes and try again.',
  TooManyRequestsException: 'Too many attempts. Wait a few minutes and try again.',
  TooManyFailedAttemptsException: 'Too many attempts. Wait a few minutes and try again.',
  PasswordResetRequiredException: 'Your password must be reset before you can sign in.',
  // Sign-up already tells a taken email (UsernameExistsException); this says no more, nor which way it was created.
  EmailInUse: 'An account with this email already exists. Sign in the way you created it: with its password, or with the same provider.',
  EmailNotVerified: 'That account has not verified its email address, so it cannot be used to sign in here.',
  FederatedSignInCancelled: 'Sign-in was cancelled. You can try again, or use your email and password.',
  FederatedSignInExpired: 'That sign-in had expired or was started in another tab. Try again.',
  FederatedSignInFailed: 'Sign-in did not complete. Try again.',
  NotSupported: 'This way of signing in is not available here.',
  LinkRequired: 'This email already has an account. Sign in with its password once to connect this sign-in to it; after that, either way works.',
  ProviderLinked: 'The account is connected. Sign in again to continue.',
  LinkFailed: 'That sign-in could not be connected to your account. Try again.',
  ReauthenticationRequired: 'Sign in with your password again, then connect.',
  PasswordAccountRequired: 'Sign in with your email and password first.',
  NetworkError: "Can't reach the sign-in service. Check your connection and try again.",
  RequestTimeoutError: "Can't reach the sign-in service. Check your connection and try again.",
  TypeError: "Can't reach the sign-in service. Check your connection and try again.",
};

/** A sentence a person can act on. Cognito's own message is kept where it is the specific one (a rejected password names the rule). */
export function describeError(error: AuthError, overrides: Record<string, string> = {}): string {
  return overrides[error.code] ?? MESSAGES[error.code] ?? error.message ?? 'Something went wrong. Try again.';
}
