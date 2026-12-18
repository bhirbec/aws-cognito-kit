import { useEffect, useState, type ReactNode } from 'react';

import type { AuthState } from '../core/index.js';
import { useAuth } from './context.js';

type Slot = ReactNode | ((state: AuthState) => ReactNode);

export interface RequireAuthProps {
  children: ReactNode;
  /** Rendered for a signed-out visitor: usually the router's redirect to the sign-in page. */
  fallback: Slot;
  /** Rendered while the first check, or the refresh of an expired session, is running. Default nothing. */
  loading?: Slot;
}

const render = (slot: Slot, state: AuthState): ReactNode => (typeof slot === 'function' ? slot(state) : slot);

/* An expired ID token backed by a good refresh token looks like being signed out until the
   refresh answers, so deciding early would send a valid user to the sign-in page. The guard waits
   instead, and the wait lasts one token exchange. Children it has already shown stay mounted
   through that wait, so a refresh never throws away the state of the page the user is on. */

/** Renders `children` for a signed-in user, `fallback` for a signed-out one, and waits rather than guess while it cannot tell. */
export function RequireAuth({ children, fallback, loading = null }: RequireAuthProps) {
  const auth = useAuth();
  const { client } = auth;
  const state: AuthState = auth;
  const [shown, setShown] = useState(false);

  const fresh = state.status === 'authenticated' && state.session.expiresAt > Date.now();
  const stale = state.status === 'authenticated' && !fresh;
  const keep = fresh || (stale && shown);

  useEffect(() => {
    if (shown !== keep) setShown(keep);
    // The wait must end: if nothing else is refreshing an expired session, this does.
    if (stale) void client.loadSession();
  });

  if (state.status === 'anonymous') return <>{render(fallback, state)}</>;
  if (keep) return <>{children}</>;
  return <>{render(loading, state)}</>;
}
