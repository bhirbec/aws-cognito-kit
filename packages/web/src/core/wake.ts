import type { AuthClient } from './types.js';

/** The parts of a browser this needs. Injectable for tests and for non-window hosts. */
export interface WakeTarget {
  document: Pick<Document, 'visibilityState' | 'addEventListener' | 'removeEventListener'>;
  window: Pick<Window, 'addEventListener' | 'removeEventListener'>;
}

/* The overnight case: a backgrounded tab, or a laptop closed for two days. Re-check the instant
   the user comes back, so the new token has usually landed before they can click anything. An
   interval would be throttled in exactly the background tabs this is for. `online` is the other
   way in: a refresh that failed offline can only be settled by reconnecting. */

/** Re-checks the session when the tab becomes visible, gains focus or comes back online. Returns the function that stops it. */
export function refreshOnWake(
  client: Pick<AuthClient, 'loadSession'>,
  target: WakeTarget = { document, window },
): () => void {
  const onWake = (): void => {
    if (target.document.visibilityState === 'visible') void client.loadSession();
  };
  target.document.addEventListener('visibilitychange', onWake);
  target.window.addEventListener('focus', onWake);
  target.window.addEventListener('online', onWake);
  return () => {
    target.document.removeEventListener('visibilitychange', onWake);
    target.window.removeEventListener('focus', onWake);
    target.window.removeEventListener('online', onWake);
  };
}
