import { render, type RenderResult } from '@testing-library/react';
import type { ReactElement } from 'react';

import { createAuthClient, type AuthClient } from '../../src/core/index.js';
import { AuthProvider } from '../../src/react/index.js';
import { createFakeBackend, type FakeBackend, type FakeBackendOptions } from '../../src/testing/index.js';

export const ADA = { email: 'ada@example.com', password: 'Correct-Horse-1' };

export interface World {
  backend: FakeBackend;
  client: AuthClient;
}

/** A fake pool holding Ada, and a client over it. The refresh timer is off unless a test asks. */
export const world = (options: FakeBackendOptions & { signedIn?: boolean; lead?: number } = {}): World => {
  const backend = createFakeBackend({ users: [ADA], signedInAs: options.signedIn ? ADA.email : undefined, ...options });
  return { backend, client: createAuthClient({ backend, refreshLeadSeconds: options.lead ?? 0 }) };
};

export const renderWithAuth = (ui: ReactElement, client: AuthClient): RenderResult =>
  render(<AuthProvider client={client}>{ui}</AuthProvider>);
