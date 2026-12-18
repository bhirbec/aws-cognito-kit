import { act, render, screen, waitFor } from '@testing-library/react';
import { userEvent } from '@testing-library/user-event';
import { useEffect, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { AuthProvider, RequireAuth } from '../../src/react/index.js';
import { renderWithAuth, world } from './helpers.js';

const HOUR = 3600_000;
let mounts = 0;

/** A page with state of its own: remounting it loses the draft. */
const Page = () => {
  const [draft, setDraft] = useState('');
  useEffect(() => void mounts++, []);
  return <input aria-label="draft" value={draft} onChange={(e) => setDraft(e.target.value)} />;
};

const guarded = (
  <RequireAuth fallback={<p>go to sign-in</p>} loading={<p>checking</p>}>
    <Page />
  </RequireAuth>
);

describe('RequireAuth', () => {
  it('waits during the first check instead of redirecting a signed-in user', async () => {
    const { backend, client } = world({ signedIn: true });
    const release = backend.hold('fetchSession');
    renderWithAuth(guarded, client);
    expect(screen.getByText('checking')).toBeDefined();
    expect(screen.queryByText('go to sign-in')).toBeNull();
    release();
    expect(await screen.findByLabelText('draft')).toBeDefined();
  });

  it('renders the fallback for a visitor, with the state for those who want it', async () => {
    const { client } = world();
    renderWithAuth(
      <RequireAuth fallback={(state) => <p>fallback:{state.status}</p>}>
        <Page />
      </RequireAuth>,
      client,
    );
    expect(await screen.findByText('fallback:anonymous')).toBeDefined();
    expect(screen.queryByLabelText('draft')).toBeNull();
  });

  it('renders nothing while waiting unless told otherwise', () => {
    const { backend, client } = world({ signedIn: true });
    backend.hold('fetchSession');
    const view = renderWithAuth(<RequireAuth fallback={<p>go to sign-in</p>}><Page /></RequireAuth>, client);
    expect(view.container.textContent).toBe('');
  });

  it('a route entered with an expired token waits for the refresh, then renders: no redirect', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1), toFake: ['Date'] });
    const { backend, client } = world({ signedIn: true });
    await client.loadSession();
    vi.setSystemTime(Date.now() + 2 * HOUR); // the tab sat open; nothing has re-checked yet
    const release = backend.hold('fetchSession');

    renderWithAuth(guarded, client);
    expect(screen.getByText('checking')).toBeDefined();
    expect(screen.queryByText('go to sign-in')).toBeNull();
    release();
    expect(await screen.findByLabelText('draft')).toBeDefined();
    expect(backend.calls.refresh).toBe(1);
  });

  it('starts the refresh itself when nothing else is checking, so the wait always ends', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1), toFake: ['Date'] });
    const { backend, client } = world({ signedIn: true });
    // The provider is mounted and has done its check; the user is on a page with no guard.
    const view = render(<AuthProvider client={client} refreshOnWake={false}><p>public page</p></AuthProvider>);
    await waitFor(() => expect(client.getState().status).toBe('authenticated'));
    vi.setSystemTime(Date.now() + 2 * HOUR);
    const calls = backend.calls.fetchSession;

    // They step into a guarded page. Nothing but the guard knows the token has lapsed.
    view.rerender(<AuthProvider client={client} refreshOnWake={false}>{guarded}</AuthProvider>);
    expect(screen.getByText('checking')).toBeDefined();
    expect(await screen.findByLabelText('draft')).toBeDefined();
    expect(backend.calls.fetchSession).toBe(calls + 1);
    expect(backend.calls.refresh).toBe(1);
  });

  it('keeps a mounted page, and its state, through an expired token and its refresh', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1), toFake: ['Date'] });
    mounts = 0;
    const { backend, client } = world({ signedIn: true });
    // A new guard element each time, so every re-render really re-renders the guard.
    const tree = (tick: number) => (
      <AuthProvider client={client} refreshOnWake={false}>
        <RequireAuth key="guard" fallback={<p>go to sign-in</p>} loading={<p>checking {tick}</p>}>
          <Page />
        </RequireAuth>
      </AuthProvider>
    );
    const view = render(tree(0));
    const input = await screen.findByLabelText<HTMLInputElement>('draft');
    await userEvent.setup({ advanceTimers: vi.advanceTimersByTime }).type(input, 'unsaved');

    // The token lapses and a refresh is under way when the page re-renders.
    vi.setSystemTime(Date.now() + 2 * HOUR);
    const release = backend.hold('fetchSession');
    view.rerender(tree(1));
    expect(screen.queryByText(/checking/)).toBeNull();
    expect(screen.getByLabelText<HTMLInputElement>('draft').value).toBe('unsaved');
    view.rerender(tree(2));
    expect(screen.getByLabelText<HTMLInputElement>('draft').value).toBe('unsaved');

    release();
    await act(() => client.loadSession());
    expect(backend.calls.refresh).toBe(1);
    expect(screen.getByLabelText<HTMLInputElement>('draft').value).toBe('unsaved');
    expect(mounts).toBe(1);
  });

  it('keeps a mounted page through a refresh that fails for a passing reason', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1), toFake: ['Date'] });
    mounts = 0;
    const { backend, client } = world({ signedIn: true });
    renderWithAuth(guarded, client);
    await screen.findByLabelText('draft');

    vi.setSystemTime(Date.now() + 2 * HOUR);
    backend.setOffline(true);
    await act(() => client.loadSession());
    expect(screen.getByLabelText('draft')).toBeDefined();
    expect(screen.queryByText('go to sign-in')).toBeNull();

    backend.setOffline(false);
    await act(() => client.loadSession());
    expect(mounts).toBe(1);
  });

  it('a route entered while the refresh keeps failing waits, and renders once it succeeds', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1), toFake: ['Date'] });
    const { backend, client } = world({ signedIn: true });
    await client.loadSession();
    vi.setSystemTime(Date.now() + 2 * HOUR);
    backend.setOffline(true);

    renderWithAuth(
      <RequireAuth fallback={<p>go to sign-in</p>} loading={(state) => <p>waiting:{state.error?.code ?? 'none'}</p>}>
        <Page />
      </RequireAuth>,
      client,
    );
    expect(await screen.findByText('waiting:NetworkError')).toBeDefined();
    const calls = backend.calls.fetchSession;
    await act(() => Promise.resolve());
    expect(backend.calls.fetchSession).toBe(calls); // it waits; it does not hammer

    backend.setOffline(false);
    act(() => void window.dispatchEvent(new Event('online')));
    expect(await screen.findByLabelText('draft')).toBeDefined();
  });

  it('unmounts the page and shows the fallback when the session really ends', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1), toFake: ['Date'] });
    const { backend, client } = world({ signedIn: true });
    renderWithAuth(guarded, client);
    await screen.findByLabelText('draft');

    backend.revokeRefreshToken();
    vi.setSystemTime(Date.now() + 2 * HOUR);
    await act(() => client.loadSession());
    expect(screen.getByText('go to sign-in')).toBeDefined();
    expect(screen.queryByLabelText('draft')).toBeNull();
  });

  it('after a sign-out, an expired session signed into again waits like any first visit', async () => {
    vi.useFakeTimers({ now: Date.UTC(2026, 0, 1), toFake: ['Date'] });
    const { backend, client } = world({ signedIn: true });
    renderWithAuth(guarded, client);
    await screen.findByLabelText('draft');
    await act(() => client.signOut());
    expect(screen.getByText('go to sign-in')).toBeDefined();

    await act(() => client.signIn({ username: 'ada@example.com', password: 'Correct-Horse-1' }));
    await screen.findByLabelText('draft');
    await waitFor(() => expect(backend.calls.signIn).toBe(1));
  });

  it('a device with a wrong clock still gets in: the guard never waits on a clock that will not agree', async () => {
    // The device is five hours ahead, so every token looks expired the moment it arrives.
    const realNow = Date.UTC(2026, 0, 1);
    vi.useFakeTimers({ now: realNow + 5 * HOUR, toFake: ['Date'] });
    const { backend, client } = world({ signedIn: true, now: () => realNow });
    renderWithAuth(guarded, client);
    expect(await screen.findByLabelText('draft')).toBeDefined();
    const calls = backend.calls.fetchSession;
    await act(() => Promise.resolve());
    expect(backend.calls.fetchSession).toBe(calls); // and it does not loop
  });
});
