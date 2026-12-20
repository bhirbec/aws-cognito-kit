import type { AuthError } from './errors.js';
import type { PasswordPolicy } from './password.js';

/** Which of a user's two JWTs: the ID token (who they are) or the access token (what they may call). */
export type TokenUse = 'id' | 'access';

/** The tokens a backend holds for the signed-in user. */
export interface BackendTokens {
  idToken: string;
  accessToken: string;
}

/** A signed-in user, as the browser knows them. Claims come from the browser's own stored ID token and are not verified here: servers verify. */
export interface Session {
  idToken: string;
  accessToken: string;
  /** The `sub` claim: the stable user id servers should key on. */
  userId: string;
  username: string;
  email?: string;
  claims: Readonly<Record<string, unknown>>;
  /** Local-clock milliseconds until which these tokens can be trusted to be accepted. */
  expiresAt: number;
}

/** What one session check found. `unavailable` is "could not tell" and never means signed out. */
export type SessionResult =
  | { status: 'authenticated'; session: Session }
  | { status: 'anonymous' }
  | { status: 'unavailable'; error: AuthError };

/** What the app should show. `loading` is the first check only; a held session survives failed checks, with the failure in `error`. */
export type AuthState =
  | { status: 'loading'; session: null; error: null }
  | { status: 'authenticated'; session: Session; error: AuthError | null }
  | { status: 'anonymous'; session: null; error: AuthError | null };

export interface CodeDelivery {
  /** A masked address, such as `a***@e***.com`, when Cognito names one. */
  destination?: string;
  medium?: 'EMAIL' | 'SMS';
}

export interface SignInInput {
  username: string;
  password: string;
}

/** `unsupported` is a challenge this kit has no flow for yet (MFA, a forced new password); `step` is Cognito's name for it. */
export type SignInResult =
  | { status: 'signedIn' }
  | { status: 'confirmSignUp' }
  | { status: 'resetPassword' }
  | { status: 'unsupported'; step: string };

export interface SignUpInput {
  username: string;
  password: string;
  /** User attributes, such as `{ email }`. */
  attributes?: Record<string, string>;
}

export type SignUpResult =
  | { status: 'confirmSignUp'; userId?: string; delivery?: CodeDelivery }
  | { status: 'done'; userId?: string };

export interface ConfirmSignUpInput {
  username: string;
  code: string;
  /** Lets this account take an email or phone alias already used by another account. */
  forceAliasCreation?: boolean;
}

export interface ConfirmResetPasswordInput {
  username: string;
  code: string;
  newPassword: string;
}

export interface RedirectSignInInput {
  /** The identity provider's name in the pool, such as `Google`. */
  provider: string;
  /** A path on this site to come back to, handed back by `completeRedirect`. */
  returnTo?: string;
}

/** How a redirect sign-in ended. `returnTo` is the path the sign-in was started with, when there was one, failed or not. */
export type RedirectResult =
  | { status: 'signedIn'; returnTo?: string }
  | { status: 'failed'; error: AuthError; returnTo?: string }
  /** The page is leaving again, for the second pass through the provider that a fresh link needs. */
  | { status: 'redirecting' };

export type BackendEvent = 'signedIn' | 'signedOut' | 'tokenRefresh';

/** The port between the kit and a sign-in service. `aws-cognito-kit/cognito` implements it for a user pool, `aws-cognito-kit/testing` in memory. Methods reject with an error carrying a Cognito-style `name` or `code`. */
export interface AuthBackend {
  /** The stored tokens, refreshed when close to expiry; null when nobody is signed in. Rejects when it cannot tell. */
  fetchSession(options?: { forceRefresh?: boolean }): Promise<BackendTokens | null>;
  signIn(input: SignInInput): Promise<SignInResult>;
  signUp(input: SignUpInput): Promise<SignUpResult>;
  confirmSignUp(input: ConfirmSignUpInput): Promise<void>;
  resendSignUpCode(input: { username: string }): Promise<CodeDelivery>;
  resetPassword(input: { username: string }): Promise<CodeDelivery>;
  confirmResetPassword(input: ConfirmResetPasswordInput): Promise<void>;
  signOut(options?: { global?: boolean }): Promise<void>;
  /** Leaves the page for the provider's sign-in. Only backends that federate a provider have it. */
  signInWithRedirect?(input: RedirectSignInInput): Promise<void>;
  /** Finishes a redirect sign-in on the callback page, `url` being that page's full address. Never rejects. */
  completeRedirect?(url: string): Promise<RedirectResult>;
  /** For the password account signed in now: allows the next sign-in through `provider` with the same verified email to link to it, then leaves for the provider. */
  linkProviderWithRedirect?(input: RedirectSignInInput): Promise<void>;
  /** Identity changes the backend learns of by itself, such as another tab signing out. */
  subscribe?(listener: (event: BackendEvent) => void): () => void;
  /** Releases what the backend holds open, such as a cross-tab channel. */
  dispose?(): void;
}

export interface AuthClientOptions {
  backend: AuthBackend;
  /** The pool's password rules, for forms to check before a round trip. Defaults to Cognito's. */
  passwordPolicy?: Partial<PasswordPolicy>;
  /** Seconds before expiry at which a timer refreshes the session, so a page left open keeps a fresh token. 0 turns the timer off. Default 30. */
  refreshLeadSeconds?: number;
  /** The clock, in milliseconds. For tests. */
  now?: () => number;
}

export interface AuthClient {
  /** The current session, refreshed when needed. Single-flight and never rejects. */
  loadSession(options?: { forceRefresh?: boolean }): Promise<SessionResult>;
  /** The latest known state, synchronously. `loading` until the first check has finished. */
  getState(): AuthState;
  /** Calls `listener` after every state change. Returns the unsubscribe function. */
  subscribe(listener: () => void): () => void;
  /** The state once the first check has finished. */
  ready(): Promise<AuthState>;
  /** A currently valid token, or null when signed out or unavailable. */
  getToken(use: TokenUse): Promise<string | null>;
  /** `{ Authorization: 'Bearer …' }` for a fetch, or `{}` when there is no token. */
  authHeader(use: TokenUse): Promise<Record<string, string>>;
  signIn(input: SignInInput): Promise<SignInResult>;
  signUp(input: SignUpInput): Promise<SignUpResult>;
  confirmSignUp(input: ConfirmSignUpInput): Promise<void>;
  resendSignUpCode(input: { username: string }): Promise<CodeDelivery>;
  resetPassword(input: { username: string }): Promise<CodeDelivery>;
  confirmResetPassword(input: ConfirmResetPasswordInput): Promise<void>;
  signOut(options?: { global?: boolean }): Promise<void>;
  /** Whether the backend can sign in through a provider: a form shows "Continue with …" only then. */
  readonly redirectSignIn: boolean;
  /** Leaves the page for `input.provider`'s sign-in. Rejects with `NotSupported` on a backend without one. */
  signInWithRedirect(input: RedirectSignInInput): Promise<void>;
  /** On the callback page: checks the answer (state, PKCE, nonce, issuer, client), stores the session and resolves once the state says who signed in. Never rejects. */
  completeRedirect(url?: string): Promise<RedirectResult>;
  /**
   * After a `LinkRequired` refusal and a password sign-in: lets this account take the provider
   * identity, then leaves for the provider, which comes back signed in as this account. The pool
   * must be built with `duplicateEmail: 'linkWithPassword'` (docs/federated-sign-in.md, "Linking").
   */
  linkProviderWithRedirect(input: RedirectSignInInput): Promise<void>;
  readonly passwordPolicy: PasswordPolicy;
  /** Stops the refresh timer and releases the backend. */
  dispose(): void;
}
