import { AuthError, isSessionEnded, toAuthError } from './errors.js';
import { DEFAULT_PASSWORD_POLICY } from './password.js';
import type {
  AuthClient,
  AuthClientOptions,
  AuthState,
  BackendTokens,
  CodeDelivery,
  RedirectResult,
  Session,
  SessionResult,
  TokenUse,
} from './types.js';

const LOADING: AuthState = { status: 'loading', session: null, error: null };
const ANONYMOUS: AuthState = { status: 'anonymous', session: null, error: null };

/* A backend that calls tokens valid while the local clock says they expired means the clock is
   off, not the tokens. They are trusted for this long, so a guard waiting on a fresh answer
   always gets one instead of waiting for a clock that will never agree. */
const SKEWED_CLOCK_TRUST_MS = 30_000;
const MAX_TIMER_MS = 2 ** 31 - 1;

/** The session state of one browser: who is signed in, kept fresh, with sign-in and recovery flows over `options.backend`. */
export function createAuthClient(options: AuthClientOptions): AuthClient {
  const { backend } = options;
  const now = options.now ?? Date.now;
  const leadMs = (options.refreshLeadSeconds ?? 30) * 1000;
  const passwordPolicy = { ...DEFAULT_PASSWORD_POLICY, ...options.passwordPolicy };
  const listeners = new Set<() => void>();

  let state = LOADING;
  let inflight: Promise<SessionResult> | null = null;
  // Bumped by every sign-in and sign-out: a check that started under another identity is stale.
  let identity = 0;
  let mutation: Promise<unknown> | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let disposed = false;

  const setState = (next: AuthState): void => {
    if (next === state) return;
    state = next;
    schedule();
    for (const listener of [...listeners]) listener();
  };

  /* One refresh shortly before expiry, so a page that sits open in the foreground never holds an
     expired token. A lapsed timer is never re-armed here: a tab asleep past it is caught by the
     wake check, and re-arming on a failed refresh would loop. */
  const schedule = (): void => {
    if (timer) clearTimeout(timer);
    timer = null;
    if (disposed || leadMs <= 0 || state.status !== 'authenticated') return;
    const delay = state.session.expiresAt - leadMs - now();
    if (delay <= 0) return;
    timer = setTimeout(() => void loadSession(), Math.min(delay, MAX_TIMER_MS));
    (timer as { unref?: () => void }).unref?.();
  };

  const toSession = (tokens: BackendTokens): Session => {
    const id = decodePayload(tokens.idToken);
    const access = decodePayload(tokens.accessToken);
    const exp = Math.min(numeric(id.exp), numeric(access.exp)) * 1000;
    const username = id['cognito:username'] ?? access.username ?? id.sub;
    return {
      idToken: tokens.idToken,
      accessToken: tokens.accessToken,
      userId: String(id.sub ?? access.sub ?? ''),
      username: String(username ?? ''),
      email: typeof id.email === 'string' ? id.email : undefined,
      claims: id,
      expiresAt: exp > now() ? exp : now() + SKEWED_CLOCK_TRUST_MS,
    };
  };

  const apply = (result: SessionResult): void => {
    const prev = state;
    if (result.status === 'authenticated') {
      const same =
        prev.status === 'authenticated' &&
        prev.error === null &&
        prev.session.idToken === result.session.idToken &&
        prev.session.accessToken === result.session.accessToken &&
        prev.session.expiresAt > now();
      setState(same ? prev : { status: 'authenticated', session: result.session, error: null });
    } else if (result.status === 'anonymous') {
      setState(ANONYMOUS);
    } else if (prev.status === 'authenticated') {
      // Could not tell: keep the session we have and let the next check settle it.
      setState(prev.error?.code === result.error.code ? prev : { ...prev, error: result.error });
    } else {
      // Nothing to keep. Anonymous rather than a first load that waits forever while offline.
      setState({ status: 'anonymous', session: null, error: result.error });
    }
  };

  const resolveSession = async (opts?: { forceRefresh?: boolean }): Promise<SessionResult> => {
    for (;;) {
      if (mutation) await mutation.catch(() => undefined);
      const startedAs = identity;
      let result: SessionResult;
      try {
        const tokens = await backend.fetchSession(opts);
        result = tokens
          ? { status: 'authenticated', session: toSession(tokens) }
          : { status: 'anonymous' };
      } catch (thrown) {
        const error = toAuthError(thrown);
        result = isSessionEnded(error) ? { status: 'anonymous' } : { status: 'unavailable', error };
      }
      // A sign-in or sign-out landed while this check ran: its answer is about someone else.
      if (startedAs !== identity || mutation) continue;
      apply(result);
      return result;
    }
  };

  /* Single-flight: a tab waking from sleep asks from several places at once (the wake handler,
     the navigation that follows, every request that needs a token). Without this each would run
     its own refresh and race to store the result. */
  const loadSession = (opts?: { forceRefresh?: boolean }): Promise<SessionResult> => {
    if (inflight) {
      const current = inflight;
      return opts?.forceRefresh ? current.then(() => loadSession(opts)) : current;
    }
    const pending = resolveSession(opts);
    inflight = pending;
    void pending.finally(() => {
      if (inflight === pending) inflight = null;
    });
    return pending;
  };

  // While one runs, session checks wait for it: it decides who is signed in.
  const mutate = <T>(run: Promise<T>): Promise<T> => {
    mutation = run;
    const clear = (): void => {
      if (mutation === run) mutation = null;
    };
    run.then(clear, clear);
    return run;
  };

  const call = async <T>(run: () => Promise<T>): Promise<T> => {
    try {
      return await run();
    } catch (thrown) {
      throw toAuthError(thrown);
    }
  };

  const unsubscribeBackend = backend.subscribe?.((event) => {
    if (disposed) return;
    if (event === 'signedOut') {
      identity++;
      setState(ANONYMOUS);
    } else {
      if (event === 'signedIn') identity++;
      void loadSession();
    }
  });

  const getToken = async (use: TokenUse): Promise<string | null> => {
    const result = await loadSession();
    if (result.status !== 'authenticated') return null;
    return use === 'id' ? result.session.idToken : result.session.accessToken;
  };

  return {
    loadSession,
    getState: () => state,
    subscribe(listener) {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
    async ready() {
      if (state.status === 'loading') await loadSession();
      return state;
    },
    getToken,
    async authHeader(use): Promise<Record<string, string>> {
      const token = await getToken(use);
      return token ? { Authorization: `Bearer ${token}` } : {};
    },

    async signIn(input) {
      const result = await call(() =>
        mutate(
          backend.signIn(input).then((r) => {
            if (r.status === 'signedIn') identity++;
            return r;
          }),
        ),
      );
      // Resolve only once the state says so, so a redirect that follows meets a guard that agrees.
      if (result.status === 'signedIn') await loadSession();
      return result;
    },

    async signOut(opts) {
      identity++;
      // The user asked: look signed out now, whatever the network does.
      setState(ANONYMOUS);
      try {
        await mutate(backend.signOut(opts));
      } catch (thrown) {
        // The stored session may have survived. Say what is true rather than what was asked.
        await loadSession();
        throw toAuthError(thrown);
      }
    },

    redirectSignIn: !!(backend.signInWithRedirect && backend.completeRedirect),

    signInWithRedirect: (input) =>
      call(() => {
        if (!backend.signInWithRedirect) throw new AuthError('NotSupported', 'This sign-in service federates no provider.');
        return backend.signInWithRedirect(input);
      }),

    linkProviderWithRedirect: (input) =>
      call(() => {
        if (!backend.linkProviderWithRedirect) throw new AuthError('NotSupported', 'This sign-in service does not link accounts.');
        return backend.linkProviderWithRedirect(input);
      }),

    async completeRedirect(url = window.location.href) {
      if (!backend.completeRedirect) return { status: 'failed', error: new AuthError('NotSupported', 'This sign-in service federates no provider.') };
      const complete = backend.completeRedirect;
      const result = await mutate(
        complete(url).then(
          (r) => {
            if (r.status === 'signedIn') identity++;
            return r;
          },
          (thrown): RedirectResult => ({ status: 'failed', error: toAuthError(thrown) }),
        ),
      );
      // As after a password sign-in: resolve once the state agrees, so the page it returns to does too.
      if (result.status === 'signedIn') await loadSession();
      return result;
    },

    signUp: (input) => call(() => backend.signUp(input)),
    confirmSignUp: (input) => call(() => backend.confirmSignUp(input)),
    resendSignUpCode: (input) => call(() => backend.resendSignUpCode(input)).catch(unknownUserIsSilent),
    resetPassword: (input) => call(() => backend.resetPassword(input)).catch(unknownUserIsSilent),
    confirmResetPassword: (input) => call(() => backend.confirmResetPassword(input)),

    passwordPolicy,

    dispose() {
      disposed = true;
      if (timer) clearTimeout(timer);
      timer = null;
      unsubscribeBackend?.();
      backend.dispose?.();
      listeners.clear();
    },
  };
}

/* An app client without PreventUserExistenceErrors answers "no such user" where a hardened one
   pretends to send a code. Asking for a code must not tell a stranger which emails have accounts,
   whichever way the client is set. */
const unknownUserIsSilent = (error: AuthError): CodeDelivery => {
  if (error.code === 'UserNotFoundException') return {};
  throw error;
};

const numeric = (value: unknown): number => (typeof value === 'number' ? value : 0);

/** The claims of a JWT, read without verifying it. Throws an AuthError when the string is not a JWT. */
export function decodePayload(token: string): Record<string, unknown> {
  try {
    const part = token.split('.')[1] ?? '';
    const base64 = part.replace(/-/g, '+').replace(/_/g, '/');
    const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
    const claims: unknown = JSON.parse(new TextDecoder().decode(bytes));
    if (claims === null || typeof claims !== 'object' || Array.isArray(claims)) throw new Error('not an object');
    return claims as Record<string, unknown>;
  } catch (cause) {
    throw new AuthError('InvalidTokenException', 'The stored token is not a JWT.', { cause });
  }
}
