import { useCallback, useEffect, useRef, useState } from 'react';

import { toAuthError } from '../core/index.js';
import type {
  AuthClient,
  AuthError,
  CodeDelivery,
  ConfirmResetPasswordInput,
  ConfirmSignUpInput,
  RedirectSignInInput,
  SignInInput,
  SignInResult,
  SignUpInput,
  SignUpResult,
} from '../core/index.js';
import { useAuthClient } from './context.js';

export type ActionStatus = 'idle' | 'submitting' | 'success' | 'error';

export type ActionOutcome<O> = { ok: true; data: O } | { ok: false; error: AuthError };

/** One auth call as form state. `submit` never rejects: read the outcome it resolves with, or `status` and `error`. */
export interface AuthAction<I, O> {
  submit: (input: I) => Promise<ActionOutcome<O>>;
  status: ActionStatus;
  isSubmitting: boolean;
  error: AuthError | null;
  data: O | null;
  /** Back to `idle`, forgetting the last outcome. */
  reset: () => void;
}

interface ActionState<O> {
  status: ActionStatus;
  error: AuthError | null;
  data: O | null;
}

const IDLE = { status: 'idle', error: null, data: null } as const;

/** Wraps a client call in submit state. A submit made while one is running joins it, so a double click sends one request. */
export function useAuthAction<I, O>(run: (client: AuthClient, input: I) => Promise<O>): AuthAction<I, O> {
  const client = useAuthClient();
  const [state, setState] = useState<ActionState<O>>(IDLE);
  const pending = useRef<Promise<ActionOutcome<O>> | null>(null);
  // An outcome has nowhere to go once the component is gone, or once reset has forgotten it.
  const mounted = useRef(false);
  const resets = useRef(0);
  const runRef = useRef(run);
  runRef.current = run;

  /* A flag rather than a counter: StrictMode unmounts and remounts once on purpose, and a call
     started from an effect in between must still deliver to the component that remains. */
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const submit = useCallback(
    (input: I): Promise<ActionOutcome<O>> => {
      if (pending.current) return pending.current;
      const started = resets.current;
      const settle = (next: ActionState<O>): void => {
        if (mounted.current && resets.current === started) setState(next);
      };
      setState({ status: 'submitting', error: null, data: null });
      const promise: Promise<ActionOutcome<O>> = runRef
        .current(client, input)
        .then(
          (data): ActionOutcome<O> => {
            settle({ status: 'success', error: null, data });
            return { ok: true, data };
          },
          (thrown: unknown): ActionOutcome<O> => {
            const error = toAuthError(thrown);
            settle({ status: 'error', error, data: null });
            return { ok: false, error };
          },
        )
        .finally(() => {
          if (pending.current === promise) pending.current = null;
        });
      pending.current = promise;
      return promise;
    },
    [client],
  );

  const reset = useCallback(() => {
    resets.current++;
    pending.current = null;
    setState(IDLE);
  }, []);

  return { submit, reset, ...state, isSubmitting: state.status === 'submitting' };
}

export const useSignIn = (): AuthAction<SignInInput, SignInResult> =>
  useAuthAction((client, input: SignInInput) => client.signIn(input));

export const useSignUp = (): AuthAction<SignUpInput, SignUpResult> =>
  useAuthAction((client, input: SignUpInput) => client.signUp(input));

export const useConfirmSignUp = (): AuthAction<ConfirmSignUpInput, void> =>
  useAuthAction((client, input: ConfirmSignUpInput) => client.confirmSignUp(input));

export const useResendSignUpCode = (): AuthAction<{ username: string }, CodeDelivery> =>
  useAuthAction((client, input: { username: string }) => client.resendSignUpCode(input));

/** Sends the code that `useConfirmResetPassword` then spends. */
export const useResetPassword = (): AuthAction<{ username: string }, CodeDelivery> =>
  useAuthAction((client, input: { username: string }) => client.resetPassword(input));

export const useConfirmResetPassword = (): AuthAction<ConfirmResetPasswordInput, void> =>
  useAuthAction((client, input: ConfirmResetPasswordInput) => client.confirmResetPassword(input));

export const useSignOut = (): AuthAction<{ global?: boolean } | void, void> =>
  useAuthAction((client, input: { global?: boolean } | void) => client.signOut(input ?? undefined));

/** After a `LinkRequired` refusal and a password sign-in: connects the provider to this account and leaves for it. */
export const useLinkProviderWithRedirect = (): AuthAction<RedirectSignInInput, void> =>
  useAuthAction((client, input: RedirectSignInInput) => client.linkProviderWithRedirect(input));

/** Leaves the page for a provider's sign-in: `submitting` until the browser has gone, `error` if it could not start. */
export const useSignInWithRedirect = (): AuthAction<RedirectSignInInput, void> =>
  useAuthAction((client, input: RedirectSignInInput) => client.signInWithRedirect(input));
