import type { OidcClient, SigninResponse } from 'oidc-client-ts';

import { AuthError, decodePayload, toAuthError } from '../core/index.js';
import type { BackendEvent, BackendTokens, RedirectResult } from '../core/index.js';

/** Sign-in through a provider the pool federates (Google), on the pool's Cognito domain. docs/federated-sign-in.md. */
export interface CognitoOAuthConfig {
  /** The pool's domain, `https://<prefix>.auth.<region>.amazoncognito.com`: the `oauth.domain` of the construct's config output. */
  domain: string;
  /** The page Cognito sends the browser back to with a code: exactly one of the app client's callback URLs. */
  redirectUri: string;
  /**
   * One of the app client's sign-out URLs. Set, signing out of a provider's session goes through
   * the domain's `/logout` and back here, which ends the session Cognito's domain keeps for an hour
   * and would otherwise use to sign the next "Continue with Google" straight back in.
   */
  logoutUri?: string;
  /** Default `openid email`: what the app client allows. */
  scopes?: string[];
  /** The `oauth.linkIntentUrl` of the construct's config output, for a pool built with `duplicateEmail: 'linkWithPassword'`. */
  linkIntentUrl?: string;
}

interface Stored {
  idToken: string;
  accessToken: string;
  refreshToken?: string;
  /** Seconds since the epoch, from the token response's `expires_in`. */
  expiresAt: number;
  scope?: string;
}

/** Sessions that came through the hosted domain, kept apart from the client library's: it never sees them, and they never touch its keys. */
export interface OAuthSessions {
  start(provider: string, returnTo?: string, retried?: boolean): Promise<void>;
  /** Asks the link API for a permit for the password account whose access token this is. */
  requestLink(accessToken: string): Promise<void>;
  /** Never rejects: a refused or broken callback is a `failed` result. */
  complete(url: string): Promise<RedirectResult>;
  /** Whether a provider's session is stored. */
  holds(): boolean;
  /** The stored session's tokens, refreshed when close to expiry; null when there is none or Cognito ended it. */
  tokens(forceRefresh?: boolean): Promise<BackendTokens | null>;
  /** Forgets the session and revokes its refresh token; with `logoutUri` and `leave`, then goes through the domain's `/logout`. */
  signOut(leave: boolean): Promise<void>;
  subscribe(listener: (event: BackendEvent) => void): () => void;
}

export interface OAuthSessionOptions {
  userPoolId: string;
  clientId: string;
  region: string;
  oauth: CognitoOAuthConfig;
  /** Where the session is kept. Default `localStorage`. */
  storage?: Storage;
  /** Where the PKCE verifier, state and nonce wait for the callback. Default `sessionStorage`: the tab that left is the one that must come back. */
  pendingStorage?: Storage;
  /** Leaves the page. Default `location.assign`. */
  navigate?: (url: string) => void;
  now?: () => number;
}

// The client library refreshes this long before expiry too; a page never holds a token about to lapse.
const REFRESH_LEAD_SECONDS = 60;
// A sign-in left at Google for longer than this is stale: its stored state is dropped.
const PENDING_SECONDS = 600;

/* Cognito sends the trigger's message as `PreSignUp failed with error <message>.`; AWS says not to
   rely on the wording around it, so only the kit's own markers are looked for, anywhere in it. */
const TRIGGER_CODES: [string, string][] = [
  ['ACK_EMAIL_IN_USE', 'EmailInUse'],
  ['ACK_EMAIL_NOT_VERIFIED', 'EmailNotVerified'],
  ['ACK_LINK_REQUIRED', 'LinkRequired'],
  ['ACK_LINKED', 'ProviderLinked'],
  ['ACK_LINK_FAILED', 'LinkFailed'],
];

/** The kit's code for a sign-up the PreSignUp trigger (aws-cognito-kit-cdk) refused, or null. */
export const triggerCode = (message: string | null | undefined): string | null =>
  TRIGGER_CODES.find(([marker]) => message?.includes(marker))?.[1] ?? null;

export function createOAuthSessions(options: OAuthSessionOptions): OAuthSessions {
  const { userPoolId, clientId, region, oauth } = options;
  const now = options.now ?? Date.now;
  const storage = (): Storage => options.storage ?? localStorage;
  const navigate = options.navigate ?? ((url: string) => window.location.assign(url));
  const issuer = `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
  const domain = oauth.domain.replace(/\/+$/, '');
  const key = `aws-cognito-kit.oauth.${clientId}`;

  // Loaded on first use: an app that never offers a provider downloads none of it.
  let client: Promise<{ oidc: OidcClient }> | null = null;
  const load = () =>
    (client ??= import('oidc-client-ts').then((lib) => {
      const pending = new lib.WebStorageStateStore({ store: options.pendingStorage ?? sessionStorage, prefix: 'aws-cognito-kit.pending.' });
      const oidc = new lib.OidcClient({
        authority: issuer,
        client_id: clientId,
        redirect_uri: oauth.redirectUri,
        response_type: 'code',
        scope: (oauth.scopes ?? ['openid', 'email']).join(' '),
        // Cognito's discovery document names no revocation endpoint; every address is given instead.
        metadata: {
          issuer,
          authorization_endpoint: `${domain}/oauth2/authorize`,
          token_endpoint: `${domain}/oauth2/token`,
          revocation_endpoint: `${domain}/oauth2/revoke`,
          userinfo_endpoint: `${domain}/oauth2/userInfo`,
          jwks_uri: `${issuer}/.well-known/jwks.json`,
        },
        loadUserInfo: false,
        stateStore: pending,
        staleStateAgeInSeconds: PENDING_SECONDS,
      });
      return { oidc };
    }));

  const read = (): Stored | null => {
    try {
      const parsed = JSON.parse(storage().getItem(key) ?? 'null') as Stored | null;
      return parsed && typeof parsed.idToken === 'string' && typeof parsed.accessToken === 'string' ? parsed : null;
    } catch {
      return null;
    }
  };
  const write = (stored: Stored | null): void => {
    if (stored) storage().setItem(key, JSON.stringify(stored));
    else storage().removeItem(key);
  };

  /* The library checks state, PKCE and the nonce, but not who issued the tokens or for whom. A
     token for another pool or another client is refused here, before it is ever stored. */
  const verified = (response: SigninResponse, previous?: Stored): Stored => {
    const idToken = response.id_token ?? previous?.idToken;
    if (!idToken || !response.access_token) throw new AuthError('InvalidTokenException', 'Cognito returned no ID or access token.');
    const id = decodePayload(idToken);
    const access = decodePayload(response.access_token);
    const audience = Array.isArray(id.aud) ? id.aud : [id.aud];
    if (id.iss !== issuer || access.iss !== issuer || !audience.includes(clientId) || access.client_id !== clientId || id.token_use !== 'id' || access.token_use !== 'access') {
      throw new AuthError('InvalidTokenException', 'The tokens are not for this user pool and app client.');
    }
    if (previous && id.sub !== decodePayload(previous.idToken).sub) {
      throw new AuthError('InvalidTokenException', 'The refreshed tokens are for another user.');
    }
    return {
      idToken,
      accessToken: response.access_token,
      // Cognito's refresh answer carries no refresh token (Lite has no rotation): the old one stays good.
      refreshToken: response.refresh_token ?? previous?.refreshToken,
      expiresAt: response.expires_at ?? Math.min(Number(id.exp), Number(access.exp)),
      scope: response.scope ?? previous?.scope,
    };
  };

  const describe = (thrown: unknown): AuthError => {
    const error = thrown as { name?: string; error?: string | null; error_description?: string | null; message?: string };
    if (error?.name === 'ErrorResponse') {
      const code = triggerCode(error.error_description) ?? triggerCode(error.error);
      if (code) return new AuthError(code, error.error_description ?? code, { cause: thrown });
      // What Cognito forwards for a refusal at Google is not documented: access_denied is OAuth's word for it.
      if (error.error === 'access_denied' || /cancel/i.test(error.error_description ?? '')) {
        return new AuthError('FederatedSignInCancelled', 'The sign-in was cancelled.', { cause: thrown });
      }
      if (error.error === 'invalid_grant') return new AuthError('NotAuthorizedException', error.error_description ?? 'invalid_grant', { cause: thrown });
      return new AuthError('FederatedSignInFailed', error.error_description || error.error || 'The sign-in failed.', { cause: thrown });
    }
    if (/No (matching )?state/.test(error?.message ?? '')) {
      return new AuthError('FederatedSignInExpired', 'This sign-in was not started in this tab, or has already been used.', { cause: thrown });
    }
    return toAuthError(thrown);
  };

  const start = async (provider: string, returnTo?: string, retried = false): Promise<void> => {
    if (returnTo !== undefined && !isLocalPath(returnTo)) throw new AuthError('InvalidParameterException', 'returnTo must be a path on this site.');
    const { oidc } = await load();
    await oidc.clearStaleState();
    const request = await oidc.createSigninRequest({
      state: { returnTo, provider, retried },
      nonce: randomString(),
      extraQueryParams: { identity_provider: provider },
    });
    navigate(request.url);
  };

  return {
    start,

    async complete(url) {
      const { oidc } = await load();
      let response: SigninResponse;
      try {
        response = await oidc.processSigninResponse(url);
      } catch (thrown) {
        const error = describe(thrown);
        const state = (thrown as { state?: { provider?: unknown; retried?: unknown } }).state;
        /* The trigger links on the first attempt and Cognito still refuses that attempt; the second
           finds the identity linked and signs the account in. Once only, so a loop is impossible. */
        if (error.code === 'ProviderLinked' && typeof state?.provider === 'string' && state.retried !== true) {
          await start(state.provider, returning(state).returnTo, true);
          return { status: 'redirecting' };
        }
        return { status: 'failed', error, ...returning(state) };
      }
      let stored: Stored;
      try {
        stored = verified(response);
      } catch (thrown) {
        return { status: 'failed', error: toAuthError(thrown), ...returning(response.userState) };
      }
      write(stored);
      return { status: 'signedIn', ...returning(response.userState) };
    },

    async requestLink(accessToken) {
      if (!oauth.linkIntentUrl) throw new AuthError('NotSupported', 'This pool does not link accounts.');
      const response = await fetch(oauth.linkIntentUrl, { method: 'POST', headers: { authorization: `Bearer ${accessToken}` } });
      if (response.ok) return;
      const body = (await response.json().catch(() => ({}))) as { code?: unknown; message?: unknown };
      const code = typeof body.code === 'string' ? body.code : response.status === 401 ? 'NotAuthorizedException' : 'LinkFailed';
      throw new AuthError(code, `The link API answered ${response.status}.`);
    },

    holds: () => read() !== null,

    async tokens(forceRefresh) {
      const stored = read();
      if (!stored) return null;
      const seconds = now() / 1000;
      if (!forceRefresh && stored.expiresAt - REFRESH_LEAD_SECONDS > seconds) return pick(stored);
      if (!stored.refreshToken) {
        write(null);
        return null;
      }
      const { oidc } = await load();
      try {
        // RefreshState's shape: the class is typed public but not exported at runtime (3.5.0).
        const state = { refresh_token: stored.refreshToken, id_token: stored.idToken, session_state: null, scope: stored.scope, profile: decodePayload(stored.idToken) as never };
        const response = await oidc.useRefreshToken({ state });
        // Another tab may have signed out while this refresh was in flight.
        if (!read()) return null;
        const next = verified(response, stored);
        write(next);
        return pick(next);
      } catch (thrown) {
        const error = describe(thrown);
        if (error.code === 'NotAuthorizedException') {
          // Cognito refused the refresh token itself: expired, revoked, or the user is gone.
          write(null);
          return null;
        }
        // Could not tell. Tokens still inside their lifetime are still good, as the client library does.
        if (!forceRefresh && stored.expiresAt > seconds) return pick(stored);
        throw error;
      }
    },

    async signOut(leave) {
      const stored = read();
      write(null);
      if (!stored) return;
      if (stored.refreshToken) {
        try {
          const { oidc } = await load();
          await oidc.revokeToken(stored.refreshToken, 'refresh_token');
        } catch {
          // Offline: the token is no longer stored anywhere, and it lapses on its own.
        }
      }
      if (leave && oauth.logoutUri) {
        navigate(`${domain}/logout?${new URLSearchParams({ client_id: clientId, logout_uri: oauth.logoutUri })}`);
      }
    },

    subscribe(listener) {
      if (typeof window === 'undefined') return () => undefined;
      const onStorage = (event: StorageEvent): void => {
        if (event.key !== key && event.key !== null) return;
        if (event.key === null || event.newValue === null) listener('signedOut');
        else listener(event.oldValue === null ? 'signedIn' : 'tokenRefresh');
      };
      window.addEventListener('storage', onStorage);
      return () => window.removeEventListener('storage', onStorage);
    },
  };
}

const returning = (state: unknown): { returnTo?: string } => {
  const returnTo = (state as { returnTo?: unknown } | null | undefined)?.returnTo;
  return typeof returnTo === 'string' && isLocalPath(returnTo) ? { returnTo } : {};
};

const pick = (stored: Stored): BackendTokens => ({ idToken: stored.idToken, accessToken: stored.accessToken });

/** A path on this site, never another origin: `//evil.example` and `/\evil.example` are other hosts to a browser. */
export const isLocalPath = (path: string): boolean => /^\/(?![/\\])/.test(path) && !/[\u0000-\u001f]/.test(path);

const randomString = (): string => {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
