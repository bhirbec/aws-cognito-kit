import { AuthError } from '../core/index.js';
import type {
  AuthBackend,
  BackendEvent,
  BackendTokens,
  CodeDelivery,
  RedirectResult,
} from '../core/index.js';

/* An in-memory sign-in service for tests and demos. It behaves like a user pool as far as the
   kit can tell, and nothing more: its tokens are JWT-shaped but signed with nothing, so no server
   verifier accepts them. Never a stand-in for a real Cognito end-to-end test. */

export interface FakeUser {
  email: string;
  password: string;
  /** Defaults to true. An unconfirmed user must confirm before signing in. */
  confirmed?: boolean;
  sub?: string;
  /** The provider this account came from (`Google`), for an account with no password. */
  provider?: string;
  /** Providers linked to this password account: signing in through one signs in as it. */
  linked?: string[];
}

export interface FakeBackendOptions {
  users?: FakeUser[];
  /** Start with this user's session stored, as after a page reload. */
  signedInAs?: string;
  tokenLifetimeSeconds?: number;
  /** Tokens are refreshed when this close to expiry, as the Cognito client library does. Default 60. */
  refreshThresholdSeconds?: number;
  /** The clock, in milliseconds. */
  now?: () => number;
  /** Providers it federates, such as `['Google']`: with any, it has `signInWithRedirect` and `completeRedirect`. */
  providers?: string[];
  /** As a pool built with `duplicateEmail: 'linkWithPassword'`: a password account can take a provider identity with its email after a password sign-in. */
  linking?: boolean;
}

/** What the provider says when the browser comes back: who signed in, or why not. */
export type FakeProviderAnswer = { email: string; emailVerified?: boolean } | { error: string; description?: string };

type Method = keyof Omit<AuthBackend, 'subscribe' | 'dispose'>;

export interface FakeBackend extends AuthBackend {
  /** The next `times` calls of `method` reject with a Cognito-style error named `code`. */
  failNext(method: Method, code: string, message?: string, times?: number): void;
  /** While offline, every call that needs the network rejects with `NetworkError`. A still-valid stored session is read without it. */
  setOffline(offline: boolean): void;
  /** As after 30 days or a revocation: the next refresh is rejected and the session ends. */
  revokeRefreshToken(): void;
  /** Ends the stored session without telling anyone, as clearing site data does. */
  clearStoredSession(): void;
  /** Reports an identity change as another tab would. `signedOut` also clears the stored session, `signedIn` stores one for `username`. */
  emit(event: BackendEvent, username?: string): void;
  /** Holds every later call of `method` until the returned function is called. */
  hold(method: Method): () => void;
  /** How many times each method was called, and how many token refreshes ran. */
  readonly calls: Record<Method | 'refresh', number>;
  /** Every code "emailed", newest last. */
  readonly sentCodes: { username: string; code: string; kind: 'signUp' | 'resetPassword' }[];
  readonly users: FakeUser[];
  /** Every redirect sign-in started, as the browser would have left for it. */
  readonly redirects: { provider: string; returnTo?: string }[];
  /** The callback URL the browser comes back to from the latest redirect, carrying `answer`. Applies the kit trigger's rules: one account per email, verified emails only. */
  callbackUrl(answer: FakeProviderAnswer): string;
}

const coded = (code: string, message: string): Error => Object.assign(new Error(message), { name: code });

const base64url = (value: unknown): string =>
  btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(value))))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

/** A JWT-shaped string carrying `claims`, signed with nothing. */
export const fakeJwt = (claims: Record<string, unknown>): string =>
  `${base64url({ alg: 'none', typ: 'JWT' })}.${base64url(claims)}.unsigned-fake`;

export function createFakeBackend(options: FakeBackendOptions = {}): FakeBackend {
  const now = options.now ?? Date.now;
  const lifetime = options.tokenLifetimeSeconds ?? 3600;
  const threshold = options.refreshThresholdSeconds ?? 60;
  const users = (options.users ?? []).map((u) => ({ ...u }));
  const listeners = new Set<(event: BackendEvent) => void>();
  const failures = new Map<Method, Error[]>();
  const holds = new Map<Method, Promise<void>>();
  const sentCodes: FakeBackend['sentCodes'] = [];
  const calls = {
    fetchSession: 0, signIn: 0, signUp: 0, confirmSignUp: 0, resendSignUpCode: 0,
    resetPassword: 0, confirmResetPassword: 0, signOut: 0, refresh: 0, signInWithRedirect: 0, completeRedirect: 0,
    linkProviderWithRedirect: 0,
  };
  // Who may link next: a password account's email, allowed by its own recent sign-in.
  const permits = new Map<FakeUser, string>();
  const redirects: FakeBackend['redirects'] = [];
  const answers = new Map<string, { answer: FakeProviderAnswer; provider: string; returnTo?: string }>();

  let offline = false;
  let stored: { user: FakeUser; tokens: BackendTokens; exp: number; refreshRevoked: boolean } | null = null;
  let serial = 0;

  // Password accounts only: an account from a provider has no password to match.
  const find = (username: string): FakeUser | undefined =>
    users.find((u) => !u.provider && u.email.toLowerCase() === username.trim().toLowerCase());

  const mint = (user: FakeUser): { tokens: BackendTokens; exp: number } => {
    const iat = Math.floor(now() / 1000);
    const exp = iat + lifetime;
    const sub = (user.sub ??= `fake-sub-${users.indexOf(user) + 1}`);
    const common = { sub, iss: 'https://fake.invalid/pool', iat, exp, jti: `fake-${++serial}` };
    return {
      exp,
      tokens: {
        idToken: fakeJwt({ ...common, token_use: 'id', aud: 'fake-client', email: user.email, email_verified: true, 'cognito:username': sub }),
        accessToken: fakeJwt({ ...common, token_use: 'access', client_id: 'fake-client', username: sub }),
      },
    };
  };

  const emit = (event: BackendEvent): void => {
    for (const listener of [...listeners]) listener(event);
  };

  const sendCode = (username: string, kind: 'signUp' | 'resetPassword'): CodeDelivery => {
    sentCodes.push({ username, kind, code: String(100000 + sentCodes.length + 1) });
    return { destination: username.replace(/^(.).*(@.).*(\..+)$/, '$1***$2***$3'), medium: 'EMAIL' };
  };

  const lastCode = (username: string, kind: 'signUp' | 'resetPassword'): string | undefined =>
    [...sentCodes].reverse().find((c) => c.kind === kind && c.username === username)?.code;

  // Every call passes here first: counted, held, failed on request, and refused while offline.
  const enter = async (method: Method, needsNetwork = true): Promise<void> => {
    calls[method]++;
    await holds.get(method);
    const failure = failures.get(method)?.shift();
    if (failure) throw failure;
    if (needsNetwork && offline) throw coded('NetworkError', 'A network error has occurred.');
  };

  if (options.signedInAs) {
    const user = find(options.signedInAs);
    if (!user) throw new Error(`createFakeBackend: no user ${options.signedInAs}`);
    stored = { user, ...mint(user), refreshRevoked: false };
  }

  const redirectMethods = options.providers?.length
    ? {
        async signInWithRedirect({ provider, returnTo }: { provider: string; returnTo?: string }) {
          await enter('signInWithRedirect');
          if (!options.providers!.includes(provider)) throw coded('InvalidParameterException', `No provider ${provider}.`);
          redirects.push({ provider, returnTo });
        },
        async linkProviderWithRedirect({ provider, returnTo }: { provider: string; returnTo?: string }) {
          await enter('linkProviderWithRedirect');
          if (!options.linking) throw coded('NotSupported', 'This pool does not link accounts.');
          if (!stored || stored.user.provider) throw coded('PasswordAccountRequired', 'Sign in with your email and password first.');
          permits.set(stored.user, stored.user.email.toLowerCase());
          redirects.push({ provider, returnTo });
        },
        async completeRedirect(url: string): Promise<RedirectResult> {
          await enter('completeRedirect', false);
          const state = new URL(url).searchParams.get('state') ?? '';
          const pending = answers.get(state);
          answers.delete(state);
          const failed = (code: string, message: string): RedirectResult => ({ status: 'failed', error: new AuthError(code, message), returnTo: pending?.returnTo });
          if (!pending) return failed('FederatedSignInExpired', 'This sign-in was not started in this tab, or has already been used.');
          const { answer, provider, returnTo } = pending;
          if (offline) return failed('NetworkError', 'A network error has occurred.');
          if ('error' in answer) {
            return answer.error === 'access_denied'
              ? failed('FederatedSignInCancelled', 'The sign-in was cancelled.')
              : failed('FederatedSignInFailed', answer.description ?? answer.error);
          }
          if (answer.emailVerified === false) return failed('EmailNotVerified', 'ACK_EMAIL_NOT_VERIFIED');
          let user =
            users.find((u) => u.provider === provider && u.email.toLowerCase() === answer.email.toLowerCase()) ??
            users.find((u) => u.linked?.includes(provider) && u.email.toLowerCase() === answer.email.toLowerCase());
          if (!user) {
            const existing = find(answer.email);
            if (existing && existing.confirmed !== false && options.linking) {
              // Cognito's real flow takes a second pass through the provider here; the fake signs in at once.
              if (permits.get(existing) !== answer.email.toLowerCase()) return failed('LinkRequired', 'ACK_LINK_REQUIRED');
              permits.delete(existing);
              existing.linked = [...(existing.linked ?? []), provider];
              user = existing;
            } else if (existing && existing.confirmed !== false) return failed('EmailInUse', 'ACK_EMAIL_IN_USE');
          }
          if (!user) {
            user = { email: answer.email, password: '', provider, sub: `fake-${provider.toLowerCase()}-${users.length + 1}` };
            users.push(user);
          }
          stored = { user, ...mint(user), refreshRevoked: false };
          emit('signedIn');
          return { status: 'signedIn', returnTo };
        },
      }
    : {};

  return {
    users,
    calls,
    sentCodes,
    redirects,
    ...redirectMethods,
    callbackUrl(answer) {
      const last = redirects[redirects.length - 1];
      if (!last) throw new Error('callbackUrl: no redirect sign-in was started');
      const state = `fake-state-${redirects.length}-${answers.size}`;
      answers.set(state, { answer, ...last });
      return `https://app.invalid/callback?code=fake-code&state=${state}`;
    },

    async fetchSession(opts) {
      await enter('fetchSession', false);
      if (!stored) return null;
      const remaining = stored.exp - now() / 1000;
      if (remaining > threshold && !opts?.forceRefresh) return stored.tokens;

      calls.refresh++;
      if (offline) {
        // An early refresh that fails leaves the still-valid tokens in use.
        if (remaining > 0 && !opts?.forceRefresh) return stored.tokens;
        throw coded('NetworkError', 'A network error has occurred.');
      }
      if (stored.refreshRevoked) {
        stored = null;
        emit('signedOut');
        throw coded('NotAuthorizedException', 'Refresh Token has been revoked');
      }
      stored = { ...stored, ...mint(stored.user) };
      emit('tokenRefresh');
      return stored.tokens;
    },

    async signIn({ username, password }) {
      await enter('signIn');
      const user = find(username);
      if (!user || user.password !== password) throw coded('NotAuthorizedException', 'Incorrect username or password.');
      if (user.confirmed === false) return { status: 'confirmSignUp' };
      stored = { user, ...mint(user), refreshRevoked: false };
      emit('signedIn');
      return { status: 'signedIn' };
    },

    async signUp({ username, password, attributes }) {
      await enter('signUp');
      if (users.some((u) => u.provider && u.email.toLowerCase() === username.trim().toLowerCase())) throw coded('EmailInUse', 'ACK_EMAIL_IN_USE');
      if (find(username)) throw coded('UsernameExistsException', 'An account with the given email already exists.');
      const user: FakeUser = { email: attributes?.email ?? username, password, confirmed: false };
      users.push(user);
      return { status: 'confirmSignUp', userId: `fake-sub-${users.length}`, delivery: sendCode(username, 'signUp') };
    },

    async confirmSignUp({ username, code }) {
      await enter('confirmSignUp');
      const user = find(username);
      if (!user) throw coded('UserNotFoundException', 'Username/client id combination not found.');
      if (code !== lastCode(username, 'signUp')) throw coded('CodeMismatchException', 'Invalid verification code provided, please try again.');
      user.confirmed = true;
    },

    async resendSignUpCode({ username }) {
      await enter('resendSignUpCode');
      return sendCode(username, 'signUp');
    },

    async resetPassword({ username }) {
      await enter('resetPassword');
      // Like a pool that hides which emails exist: an unknown address gets the same answer and no code.
      return find(username) ? sendCode(username, 'resetPassword') : { medium: 'EMAIL' };
    },

    async confirmResetPassword({ username, code, newPassword }) {
      await enter('confirmResetPassword');
      const user = find(username);
      if (!user || code !== lastCode(username, 'resetPassword')) {
        throw coded('CodeMismatchException', 'Invalid verification code provided, please try again.');
      }
      user.password = newPassword;
    },

    async signOut() {
      await enter('signOut', false);
      stored = null;
      emit('signedOut');
    },

    subscribe(listener) {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },

    failNext(method, code, message = code, times = 1) {
      const queue = failures.get(method) ?? [];
      for (let i = 0; i < times; i++) queue.push(coded(code, message));
      failures.set(method, queue);
    },
    setOffline(value) {
      offline = value;
    },
    revokeRefreshToken() {
      if (stored) stored.refreshRevoked = true;
    },
    clearStoredSession() {
      stored = null;
    },
    emit(event, username) {
      if (event === 'signedOut') stored = null;
      if (event === 'signedIn') {
        const user = find(username ?? '');
        if (!user) throw new Error('emit("signedIn") needs the username of a known user');
        stored = { user, ...mint(user), refreshRevoked: false };
      }
      emit(event);
    },
    hold(method) {
      let release!: () => void;
      holds.set(method, new Promise<void>((resolve) => (release = resolve)));
      return () => {
        holds.delete(method);
        release();
      };
    },
  };
}
