import { vi } from 'vitest';

import { CLIENT, POOL } from './stub.js';

/* A stand-in for the pool's hosted domain (/oauth2/authorize, /token, /revoke), installed in
   front of whatever `fetch` is already stubbed. It is not Cognito and not Google: it checks the
   PKCE verifier against the challenge, as Cognito does, and signs nothing. */

export const DOMAIN = 'https://example-app.auth.us-east-1.amazoncognito.com';
export const REDIRECT = 'https://app.example.com/auth/callback/';
export const LOGOUT = 'https://app.example.com/';
export const LINK_URL = 'https://link-api.example.com/link-intent';
export const ISSUER = `https://cognito-idp.us-east-1.amazonaws.com/${POOL}`;

const base64url = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const encode = (value: unknown): string => base64url(new TextEncoder().encode(JSON.stringify(value)));

export interface Who {
  sub: string;
  email: string;
}

/** A token shaped like the ones Cognito issues to a user who came through Google. */
export const federatedJwt = (use: 'id' | 'access', who: Who, claims: Record<string, unknown> = {}, lifetime = 3600): string => {
  const iat = Math.floor(Date.now() / 1000);
  const common = { sub: who.sub, iss: ISSUER, iat, exp: iat + lifetime, token_use: use };
  const body =
    use === 'id'
      ? {
          ...common,
          aud: CLIENT,
          email: who.email,
          email_verified: true,
          'cognito:username': `google_${who.sub}`,
          identities: [{ providerName: 'Google', providerType: 'Google', userId: '100000000000000000001', primary: 'true' }],
          auth_time: iat,
        }
      : { ...common, client_id: CLIENT, username: `google_${who.sub}`, scope: 'openid email' };
  return `${encode({ alg: 'RS256', kid: 'stub' })}.${encode({ ...body, ...claims })}.stub-signature`;
};

export function stubHostedDomain(who: Who = { sub: 'f0000000-0000-4000-8000-000000000001', email: 'ada@gmail.example' }) {
  const previous = globalThis.fetch;
  const authorizations: URL[] = [];
  const codes = new Map<string, { challenge: string; nonce: string | null; redirect: string }>();
  const requests: { path: string; form: URLSearchParams }[] = [];
  const revoked = new Set<string>();
  let network = true;
  let lifetime = 3600;
  let serial = 0;
  let tamper: (use: 'id' | 'access') => Record<string, unknown> = () => ({});

  const tokenAnswer = (nonce: string | null, withRefresh: boolean) => {
    serial++;
    return {
      id_token: federatedJwt('id', who, { ...(nonce ? { nonce } : {}), jti: `id-${serial}`, ...tamper('id') }, lifetime),
      access_token: federatedJwt('access', who, { jti: `access-${serial}`, ...tamper('access') }, lifetime),
      ...(withRefresh ? { refresh_token: `hosted-refresh-${who.sub}` } : {}),
      expires_in: lifetime,
      token_type: 'Bearer',
    };
  };

  const linkRequests: { authorization: string | null }[] = [];
  let linkAnswer: { status: number; code?: string } = { status: 204 };
  const linkApi = async (init?: RequestInit): Promise<Response> => {
    linkRequests.push({ authorization: new Headers(init?.headers).get('authorization') });
    if (!network) throw new TypeError('Failed to fetch');
    return linkAnswer.status === 204 ? new Response(null, { status: 204 }) : Response.json({ code: linkAnswer.code }, { status: linkAnswer.status });
  };

  const hosted = async (url: URL, init?: RequestInit): Promise<Response> => {
    const form = new URLSearchParams(String(init?.body ?? ''));
    requests.push({ path: url.pathname, form });
    if (!network) throw new TypeError('Failed to fetch');
    if (url.pathname === '/oauth2/revoke') {
      revoked.add(form.get('token') ?? '');
      return new Response(null, { status: 200 });
    }
    if (url.pathname !== '/oauth2/token') return new Response('not found', { status: 404 });
    if (form.get('client_id') !== CLIENT) return Response.json({ error: 'invalid_client' }, { status: 400 });
    if (form.get('grant_type') === 'authorization_code') {
      const pending = codes.get(form.get('code') ?? '');
      codes.delete(form.get('code') ?? '');
      const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(form.get('code_verifier') ?? '')));
      if (!pending || base64url(digest) !== pending.challenge || form.get('redirect_uri') !== pending.redirect) {
        return Response.json({ error: 'invalid_grant' }, { status: 400 });
      }
      return Response.json(tokenAnswer(pending.nonce, true));
    }
    if (form.get('grant_type') === 'refresh_token') {
      if (revoked.has(form.get('refresh_token') ?? '')) return Response.json({ error: 'invalid_grant' }, { status: 400 });
      // As on the Lite plan: no rotation, so no new refresh token.
      return Response.json(tokenAnswer(null, false));
    }
    return Response.json({ error: 'unsupported_grant_type' }, { status: 400 });
  };

  vi.stubGlobal(
    'fetch',
    vi.fn((input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.toString() === LINK_URL) return linkApi(init);
      return url.origin === DOMAIN ? hosted(url, init) : previous(input, init);
    }),
  );

  return {
    authorizations,
    requests,
    revoked,
    /** The browser leaving for `url`, as `navigate` would take it. */
    navigate: (url: string): void => void authorizations.push(new URL(url)),
    /** Where Cognito sends the browser back after the latest authorize request, the user having signed in at Google. */
    callback(): string {
      const authorize = authorizations[authorizations.length - 1]!;
      const code = `code-${authorizations.length}`;
      codes.set(code, {
        challenge: authorize.searchParams.get('code_challenge') ?? '',
        nonce: authorize.searchParams.get('nonce'),
        redirect: authorize.searchParams.get('redirect_uri') ?? '',
      });
      return `${REDIRECT}?code=${code}&state=${authorize.searchParams.get('state')}`;
    },
    /** Where Cognito sends the browser back with an error, keeping the request's state. */
    error(error: string, description: string): string {
      const state = authorizations[authorizations.length - 1]!.searchParams.get('state');
      return `${REDIRECT}?${new URLSearchParams({ error_description: description, state: state ?? '', error })}`;
    },
    linkRequests,
    /** What the link API answers next: 204, or a status with the kit's code. */
    answerLink: (status: number, code?: string): void => void (linkAnswer = { status, code }),
    setNetwork: (up: boolean): void => void (network = up),
    setLifetime: (seconds: number): void => void (lifetime = seconds),
    /** Claims to overwrite in the next tokens issued, such as another client's `aud`. */
    tamper: (claims: typeof tamper): void => void (tamper = claims),
    count: (path: string): number => requests.filter((r) => r.path === path).length,
  };
}
