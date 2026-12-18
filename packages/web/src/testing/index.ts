import type {
  AuthBackend,
  BackendEvent,
  BackendTokens,
  CodeDelivery,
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
}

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
    resetPassword: 0, confirmResetPassword: 0, signOut: 0, refresh: 0,
  };

  let offline = false;
  let stored: { user: FakeUser; tokens: BackendTokens; exp: number; refreshRevoked: boolean } | null = null;
  let serial = 0;

  const find = (username: string): FakeUser | undefined =>
    users.find((u) => u.email.toLowerCase() === username.trim().toLowerCase());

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

  return {
    users,
    calls,
    sentCodes,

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
