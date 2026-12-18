import {
  CognitoAuth,
  type SignInOutput,
  type StorageAdapter,
  type CodeDeliveryDetails,
} from 'amazon-cognito-identity-js';

import { AuthError, createAuthClient } from '../core/index.js';
import type {
  AuthBackend,
  AuthClient,
  AuthClientOptions,
  CodeDelivery,
  SignInResult,
} from '../core/index.js';

export interface CognitoBackendConfig {
  userPoolId: string;
  /** An app client created without a secret. */
  userPoolClientId: string;
  /** Defaults to the prefix of `userPoolId`. */
  region?: string;
  /** Sends requests somewhere other than Cognito: a proxy, or a local stub in tests. */
  endpoint?: string;
  /** Where tokens are kept. Defaults to `localStorage`, under the keys version 6 of the client library and Amplify use. */
  tokenStorage?: StorageAdapter;
  /** How a password is proven. SRP never sends it; `USER_PASSWORD_AUTH` sends it over TLS and needs that flow enabled on the app client. Default `USER_SRP_AUTH`. */
  authFlowType?: 'USER_SRP_AUTH' | 'USER_PASSWORD_AUTH';
}

/** A Cognito user pool as an `AuthBackend`, on the official client library (`amazon-cognito-identity-js` 10). */
export function createCognitoBackend(config: CognitoBackendConfig): AuthBackend {
  // Built on first use: importing or configuring this on a server must not touch a browser.
  let instance: CognitoAuth | null = null;
  const auth = (): CognitoAuth =>
    (instance ??= new CognitoAuth({
      userPoolId: config.userPoolId,
      clientId: config.userPoolClientId,
      region: config.region,
      endpoint: config.endpoint,
      tokenStorage: config.tokenStorage,
    }));

  const signIn = (username: string, password: string): Promise<SignInOutput> =>
    auth().signIn({ username, password, options: { authFlowType: config.authFlowType } });

  return {
    async fetchSession(options) {
      const { tokens } = await auth().fetchAuthSession(options?.forceRefresh ? { forceRefresh: true } : undefined);
      if (!tokens) return null;
      if (!tokens.idToken) throw new AuthError('InvalidTokenException', 'The stored session has no ID token.');
      return { idToken: tokens.idToken.toString(), accessToken: tokens.accessToken.toString() };
    },

    async signIn({ username, password }) {
      try {
        return signInResult(await signIn(username, password));
      } catch (error) {
        // The library refuses to sign in over a stored session. Someone signing in again means it.
        if ((error as Error).name !== 'UserAlreadyAuthenticatedException') throw error;
        await auth().signOut();
        return signInResult(await signIn(username, password));
      }
    },

    async signUp({ username, password, attributes }) {
      const out = await auth().signUp({ username, password, options: { userAttributes: attributes } });
      if (out.nextStep.signUpStep === 'CONFIRM_SIGN_UP') {
        return { status: 'confirmSignUp', userId: out.userId, delivery: delivery(out.nextStep.codeDeliveryDetails) };
      }
      return { status: 'done', userId: out.userId };
    },

    async confirmSignUp({ username, code, forceAliasCreation }) {
      await auth().confirmSignUp({ username, confirmationCode: code, options: { forceAliasCreation } });
    },

    async resendSignUpCode({ username }) {
      return delivery(await auth().resendSignUpCode({ username }));
    },

    async resetPassword({ username }) {
      const out = await auth().resetPassword({ username });
      return delivery(out.nextStep.codeDeliveryDetails);
    },

    async confirmResetPassword({ username, code, newPassword }) {
      await auth().confirmResetPassword({ username, confirmationCode: code, newPassword });
    },

    async signOut(options) {
      await auth().signOut(options?.global ? { global: true } : undefined);
    },

    subscribe(listener) {
      try {
        return auth().listen((payload) => {
          // A failed refresh is not an identity change: the next session check classifies it.
          if (payload.event !== 'tokenRefresh_failure') listener(payload.event);
        });
      } catch {
        // A pool id missing from the build must not take the page down as it loads: every
        // call then rejects with the library's own explanation, and the app shows signed out.
        return () => undefined;
      }
    },

    dispose() {
      instance?.dispose();
      instance = null;
    },
  };
}

export interface CognitoAuthClientConfig
  extends CognitoBackendConfig,
    Pick<AuthClientOptions, 'passwordPolicy' | 'refreshLeadSeconds'> {}

/** `createAuthClient` over a Cognito user pool: the one call a browser app needs. */
export function createCognitoAuthClient(config: CognitoAuthClientConfig): AuthClient {
  const { passwordPolicy, refreshLeadSeconds, ...backend } = config;
  return createAuthClient({ backend: createCognitoBackend(backend), passwordPolicy, refreshLeadSeconds });
}

const signInResult = (out: SignInOutput): SignInResult => {
  if (out.isSignedIn) return { status: 'signedIn' };
  const step = out.nextStep.signInStep;
  if (step === 'CONFIRM_SIGN_UP') return { status: 'confirmSignUp' };
  if (step === 'RESET_PASSWORD') return { status: 'resetPassword' };
  return { status: 'unsupported', step };
};

const delivery = (details?: CodeDeliveryDetails): CodeDelivery => ({
  destination: details?.destination,
  medium: details?.deliveryMedium,
});
