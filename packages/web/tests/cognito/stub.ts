import { vi } from 'vitest';

/* A stand-in for the Cognito user-pool HTTP API, installed as `fetch`. The real client library
   runs against it, so these tests cover the adapter and the library together. It is not Cognito:
   it checks no SRP proof and signs nothing. */

export const POOL = 'us-east-1_EXAMPLE';
export const CLIENT = 'exampleclientid';

interface StubUser {
  username: string;
  password: string;
  confirmed: boolean;
}

type Handler = (body: Record<string, unknown>) => unknown;

const base64url = (value: unknown): string =>
  btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** A JWT-shaped token expiring `secondsFromNow` from now. */
export const stubJwt = (use: 'id' | 'access', sub: string, secondsFromNow: number, serial = 0): string => {
  const iat = Math.floor(Date.now() / 1000);
  const claims = {
    sub,
    iss: `https://cognito-idp.us-east-1.amazonaws.com/${POOL}`,
    iat,
    exp: iat + secondsFromNow,
    token_use: use,
    origin_jti: `origin-${sub}`,
    jti: `jti-${serial}`,
    ...(use === 'id'
      ? { aud: CLIENT, email: `${sub}@example.com`, 'cognito:username': sub }
      : { client_id: CLIENT, username: sub }),
  };
  return `${base64url({ alg: 'RS256', kid: 'stub' })}.${base64url(claims)}.stub-signature`;
};

export const key = (suffix: string): string => `CognitoIdentityServiceProvider.${CLIENT}.${suffix}`;

/** Stores a session the way version 6 of the client library did, as a signed-in user's browser would hold it. */
export const storeV6Session = (sub: string, secondsFromNow: number, options: { clockDrift?: string } = {}): void => {
  localStorage.setItem(key('LastAuthUser'), sub);
  localStorage.setItem(key(`${sub}.idToken`), stubJwt('id', sub, secondsFromNow));
  localStorage.setItem(key(`${sub}.accessToken`), stubJwt('access', sub, secondsFromNow));
  localStorage.setItem(key(`${sub}.refreshToken`), `refresh-${sub}`);
  localStorage.setItem(key(`${sub}.clockDrift`), options.clockDrift ?? '0');
};

export const storedKeys = (): string[] => Object.keys(localStorage).filter((k) => k.startsWith(key(''))).sort();

export class CognitoError extends Error {
  constructor(readonly type: string, message = type, readonly status = 400) {
    super(message);
  }
}

export function stubCognito() {
  const users: StubUser[] = [{ username: 'ada', password: 'Correct-Horse-1', confirmed: true }];
  const requests: { operation: string; body: Record<string, unknown> }[] = [];
  let network = true;
  let serial = 0;
  const revoked = new Set<string>();
  const overrides = new Map<string, Handler>();

  const tokens = (username: string, withRefresh: boolean) => ({
    AuthenticationResult: {
      AccessToken: stubJwt('access', username, 3600, ++serial),
      IdToken: stubJwt('id', username, 3600, serial),
      ...(withRefresh ? { RefreshToken: `refresh-${username}` } : {}),
      ExpiresIn: 3600,
      TokenType: 'Bearer',
    },
  });

  const handlers: Record<string, Handler> = {
    InitiateAuth(body) {
      const params = body.AuthParameters as Record<string, string>;
      const user = users.find((u) => u.username === params.USERNAME);
      if (!user || user.password !== params.PASSWORD) throw new CognitoError('NotAuthorizedException', 'Incorrect username or password.');
      if (!user.confirmed) throw new CognitoError('UserNotConfirmedException', 'User is not confirmed.');
      return tokens(user.username, true);
    },
    GetTokensFromRefreshToken(body) {
      const refresh = String(body.RefreshToken);
      const username = refresh.replace(/^refresh-/, '');
      if (revoked.has(refresh) || !users.some((u) => u.username === username)) {
        throw new CognitoError('NotAuthorizedException', 'Refresh Token has been revoked');
      }
      return tokens(username, false);
    },
    RevokeToken(body) {
      revoked.add(String(body.Token));
      return {};
    },
    SignUp(body) {
      if (users.some((u) => u.username === body.Username)) throw new CognitoError('UsernameExistsException', 'User already exists');
      users.push({ username: String(body.Username), password: String(body.Password), confirmed: false });
      return {
        UserConfirmed: false,
        UserSub: 'sub-of-new-user',
        CodeDeliveryDetails: { Destination: 'n***@e***.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' },
      };
    },
    ConfirmSignUp(body) {
      if (body.ConfirmationCode !== '123456') throw new CognitoError('CodeMismatchException', 'Invalid verification code provided, please try again.');
      users.find((u) => u.username === body.Username)!.confirmed = true;
      return {};
    },
    ResendConfirmationCode: () => ({ CodeDeliveryDetails: { Destination: 'n***@e***.com', DeliveryMedium: 'EMAIL' } }),
    ForgotPassword: () => ({ CodeDeliveryDetails: { Destination: 'a***@e***.com', DeliveryMedium: 'EMAIL' } }),
    ConfirmForgotPassword(body) {
      if (body.ConfirmationCode !== '123456') throw new CognitoError('ExpiredCodeException', 'Invalid code provided, please request a code again.');
      users.find((u) => u.username === body.Username)!.password = String(body.Password);
      return {};
    },
  };

  const fetchStub = vi.fn(async (_url: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const operation = new Headers(init?.headers).get('X-Amz-Target')!.split('.')[1]!;
    const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
    requests.push({ operation, body });
    if (!network) throw new TypeError('Failed to fetch');
    try {
      const handler = overrides.get(operation) ?? handlers[operation];
      if (!handler) throw new CognitoError('UnknownOperationException', operation);
      return Response.json(handler(body));
    } catch (error) {
      if (!(error instanceof CognitoError)) throw error;
      return Response.json({ __type: error.type, message: error.message }, { status: error.status });
    }
  });
  vi.stubGlobal('fetch', fetchStub);

  return {
    users,
    requests,
    count: (operation: string): number => requests.filter((r) => r.operation === operation).length,
    setNetwork: (up: boolean): void => void (network = up),
    revoke: (refreshToken: string): void => void revoked.add(refreshToken),
    /** Answers `operation` with `handler` instead of the default. */
    override: (operation: string, handler: Handler): void => void overrides.set(operation, handler),
  };
}

/** Awaits `promise` while fast-forwarding the client library's retry backoff. Needs `vi.useFakeTimers`. */
export const settle = async <T>(promise: Promise<T>): Promise<T> => {
  let done = false;
  const mark = (): void => void (done = true);
  promise.then(mark, mark);
  while (!done) await vi.advanceTimersByTimeAsync(500);
  return promise;
};
