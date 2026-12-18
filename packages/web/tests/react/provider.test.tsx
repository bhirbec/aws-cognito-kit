import { act, render, screen, waitFor } from '@testing-library/react';
import { StrictMode } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { AuthProvider, useAuth } from '../../src/react/index.js';
import { world } from './helpers.js';

const Who = () => {
  const { status, user, isAuthenticated, error } = useAuth();
  return (
    <p>
      {status}:{user?.email ?? 'nobody'}:{String(isAuthenticated)}:{error?.code ?? 'ok'}
    </p>
  );
};

const text = () => screen.getByRole('paragraph').textContent;

describe('AuthProvider', () => {
  it('checks the session on mount and reports loading until it answers', async () => {
    const { backend, client } = world({ signedIn: true });
    const release = backend.hold('fetchSession');
    render(<AuthProvider client={client}><Who /></AuthProvider>);
    expect(text()).toBe('loading:nobody:false:ok');
    release();
    await waitFor(() => expect(text()).toBe('authenticated:ada@example.com:true:ok'));
    expect(backend.calls.fetchSession).toBe(1);
  });

  it('shows a visitor as anonymous', async () => {
    const { client } = world();
    render(<AuthProvider client={client}><Who /></AuthProvider>);
    await waitFor(() => expect(text()).toBe('anonymous:nobody:false:ok'));
  });

  it('re-checks when recheckKey changes, and not when the provider merely re-renders', async () => {
    const { backend, client } = world({ signedIn: true });
    const view = render(<AuthProvider client={client} recheckKey="/a"><Who /></AuthProvider>);
    await waitFor(() => expect(text()).toMatch(/^authenticated/));
    expect(backend.calls.fetchSession).toBe(1);

    view.rerender(<AuthProvider client={client} recheckKey="/a"><Who /></AuthProvider>);
    expect(backend.calls.fetchSession).toBe(1);

    view.rerender(<AuthProvider client={client} recheckKey="/b"><Who /></AuthProvider>);
    await waitFor(() => expect(backend.calls.fetchSession).toBe(2));
  });

  it('re-checks when the tab wakes, and stops listening once unmounted', async () => {
    const { backend, client } = world({ signedIn: true });
    const view = render(<AuthProvider client={client}><Who /></AuthProvider>);
    await waitFor(() => expect(text()).toMatch(/^authenticated/));

    act(() => void window.dispatchEvent(new Event('focus')));
    await waitFor(() => expect(backend.calls.fetchSession).toBe(2));
    act(() => void window.dispatchEvent(new Event('online')));
    await waitFor(() => expect(backend.calls.fetchSession).toBe(3));
    act(() => void document.dispatchEvent(new Event('visibilitychange')));
    await waitFor(() => expect(backend.calls.fetchSession).toBe(4));

    view.unmount();
    window.dispatchEvent(new Event('focus'));
    window.dispatchEvent(new Event('online'));
    document.dispatchEvent(new Event('visibilitychange'));
    await Promise.resolve();
    expect(backend.calls.fetchSession).toBe(4);
  });

  it('refreshOnWake={false} leaves the tab events alone', async () => {
    const { backend, client } = world({ signedIn: true });
    render(<AuthProvider client={client} refreshOnWake={false}><Who /></AuthProvider>);
    await waitFor(() => expect(text()).toMatch(/^authenticated/));
    act(() => void window.dispatchEvent(new Event('focus')));
    await Promise.resolve();
    expect(backend.calls.fetchSession).toBe(1);
  });

  it('a check that answers after unmount updates nothing and warns about nothing', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const { backend, client } = world({ signedIn: true });
    const release = backend.hold('fetchSession');
    const view = render(<AuthProvider client={client}><Who /></AuthProvider>);
    view.unmount();
    release();
    await client.ready();
    expect(client.getState().status).toBe('authenticated'); // the client outlives the tree
    expect(errors).not.toHaveBeenCalled();
  });

  it('survives StrictMode double effects with one shared check and one set of listeners', async () => {
    const { backend, client } = world({ signedIn: true });
    const view = render(<StrictMode><AuthProvider client={client}><Who /></AuthProvider></StrictMode>);
    await waitFor(() => expect(text()).toMatch(/^authenticated/));
    expect(backend.calls.fetchSession).toBe(1);
    act(() => void window.dispatchEvent(new Event('focus')));
    await waitFor(() => expect(backend.calls.fetchSession).toBe(2));
    view.unmount();
    window.dispatchEvent(new Event('focus'));
    await Promise.resolve();
    expect(backend.calls.fetchSession).toBe(2);
  });

  it('keeps the user signed in through a failed check, and exposes the failure', async () => {
    const { backend, client } = world({ signedIn: true });
    render(<AuthProvider client={client}><Who /></AuthProvider>);
    await waitFor(() => expect(text()).toMatch(/^authenticated/));
    backend.failNext('fetchSession', 'NetworkError');
    await act(() => client.loadSession());
    expect(text()).toBe('authenticated:ada@example.com:true:NetworkError');
  });

  it('follows sign-in, sign-out and another tab without a navigation', async () => {
    const { backend, client } = world();
    render(<AuthProvider client={client}><Who /></AuthProvider>);
    await waitFor(() => expect(text()).toMatch(/^anonymous/));
    await act(() => client.signIn({ username: 'ada@example.com', password: 'Correct-Horse-1' }));
    expect(text()).toMatch(/^authenticated:ada@example.com/);
    act(() => backend.emit('signedOut'));
    expect(text()).toMatch(/^anonymous/);
  });

  it('useAuth outside a provider says what is missing', () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    // jsdom reports the render error on window as well; it is the one this test expects.
    const quiet = (event: ErrorEvent): void => event.preventDefault();
    window.addEventListener('error', quiet);
    expect(() => render(<Who />)).toThrow(/needs an <AuthProvider>/);
    window.removeEventListener('error', quiet);
    expect(errors).toHaveBeenCalled();
  });
});
