import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useSyncExternalStore,
  type ReactNode,
} from 'react';

import { refreshOnWake } from '../core/index.js';
import type { AuthClient, AuthState, Session } from '../core/index.js';

const ClientContext = createContext<AuthClient | null>(null);

export interface AuthProviderProps {
  client: AuthClient;
  children?: ReactNode;
  /** The session is re-checked whenever this value changes. Pass the router's pathname: navigation is when access gets decided. */
  recheckKey?: unknown;
  /** Re-check when the tab becomes visible, gains focus or comes back online. Default true. */
  refreshOnWake?: boolean;
}

/** Gives the tree below it the auth client, and keeps the session fresh while it is mounted. */
export function AuthProvider({ client, children, recheckKey, refreshOnWake: wake = true }: AuthProviderProps) {
  useEffect(() => {
    void client.loadSession();
  }, [client, recheckKey]);

  useEffect(() => (wake ? refreshOnWake(client) : undefined), [client, wake]);

  return <ClientContext.Provider value={client}>{children}</ClientContext.Provider>;
}

/** The client given to the nearest `AuthProvider`. */
export function useAuthClient(): AuthClient {
  const client = useContext(ClientContext);
  if (!client) throw new Error('aws-cognito-kit: this component needs an <AuthProvider> above it.');
  return client;
}

export type AuthContextValue = AuthState & {
  /** True while a session is held, including through a refresh or a failed check. */
  isAuthenticated: boolean;
  user: Pick<Session, 'userId' | 'username' | 'email'> | null;
  client: AuthClient;
};

/** The current auth state. The component re-renders when it changes. */
export function useAuth(): AuthContextValue {
  const client = useAuthClient();
  const state = useSyncExternalStore(client.subscribe, client.getState, client.getState);
  return useMemo(() => {
    const session = state.session;
    return {
      ...state,
      isAuthenticated: state.status === 'authenticated',
      user: session ? { userId: session.userId, username: session.username, email: session.email } : null,
      client,
    };
  }, [state, client]);
}
